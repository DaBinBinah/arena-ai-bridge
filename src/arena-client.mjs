import crypto from "node:crypto"
import {
  ARENA_ORIGIN,
  DEFAULT_USER_AGENT,
  buildArenaCookieHeader,
  fetchViaNodeHttp,
  hasProxyEnv,
  isCloudflareChallenge,
  redactSecrets,
} from "./arena-auth.mjs"
import { classifyUpstreamError, explainArenaError, explainCloudflareBlock, explainRecaptchaBlock, iterateStreamLines, parseArenaStreamLine } from "./stream-parse.mjs"
import { buildToolPromptSection, createToolCallSplitter, normalizeTools } from "./tool-bridge.mjs"
import { DEFAULT_BID_DODGE_TURNS, pickDirectBattleSafeSessionId, uuid7 } from "./uuid7.mjs"

export const CREATE_EVALUATION_PATH = "/nextjs-api/stream/create-evaluation"
export const POST_EVALUATION_PATH = "/nextjs-api/stream/post-to-evaluation"

const MAX_SESSIONS = 128
// arena.ai sits behind Cloudflare WAF rules that challenge long system prompts containing
// pentest/attack payload examples, and its own API rejects very large user messages.
// Keep the whole prompt below a safe budget; system/tool instructions are clipped first
// and the most recent user text is kept from the tail.
const MAX_TOTAL_CHARS = 100000
const MAX_SYSTEM_CHARS = 12000
const MAX_TOOL_CHARS = 30000

function clipPrompt(text, max, { tail = false } = {}) {
  const raw = String(text || "")
  if (raw.length <= max) return raw
  const marker = "\n[arena-ai-bridge: prompt clipped]"
  const keep = Math.max(0, max - marker.length)
  return tail ? `${marker}${raw.slice(raw.length - keep)}` : `${raw.slice(0, keep)}${marker}`
}

function clipToolSection(text, max) {
  const raw = String(text || "").trim()
  if (raw.length <= max) return raw
  const marker = "\n[arena-ai-bridge: tool list clipped]"
  const footer = "</client_tools>"
  const keep = Math.max(0, max - marker.length - footer.length)
  return `${raw.slice(0, keep)}${marker}${footer}`
}

function extractTextFromContent(content) {
  if (typeof content === "string") return content
  if (!Array.isArray(content)) return ""
  const parts = []
  for (const block of content) {
    if (!block) continue
    if (typeof block === "string") {
      parts.push(block)
    } else if (block.type === "text" && typeof block.text === "string") {
      parts.push(block.text)
    } else if (block.type === "tool_use") {
      parts.push(
        `<client_tool_call>${JSON.stringify({ name: block.name, arguments: block.input || {} })}</client_tool_call>`,
      )
    } else if (block.type === "tool_result") {
      const inner = extractTextFromContent(block.content)
      parts.push(
        `<client_tool_result id="${block.tool_use_id || ""}">${inner}</client_tool_result>`,
      )
    }
  }
  return parts.join("\n")
}

function serializeOpenAIMessage(msg) {
  if (!msg || typeof msg !== "object") return ""
  const role = String(msg.role || "user")
  if (role === "tool") {
    const content = extractTextFromContent(msg.content)
    return `<client_tool_result id="${msg.tool_call_id || ""}" name="${msg.name || ""}">${content}</client_tool_result>`
  }
  const parts = []
  const text = extractTextFromContent(msg.content)
  if (text) parts.push(text)
  if (Array.isArray(msg.tool_calls) && msg.tool_calls.length > 0) {
    for (const tc of msg.tool_calls) {
      const fn = tc?.function || {}
      let args = fn.arguments || {}
      if (typeof args === "string") {
        try {
          args = JSON.parse(args)
        } catch {
          args = { raw: args }
        }
      }
      parts.push(`<client_tool_call>${JSON.stringify({ name: fn.name, arguments: args })}</client_tool_call>`)
    }
  }
  return parts.join("\n")
}

export function buildFullPrompt({ systemText, messages, toolSection }) {
  const systemBlock = [
    clipPrompt(String(systemText || "").trim(), MAX_SYSTEM_CHARS),
    clipToolSection(toolSection, MAX_TOOL_CHARS),
  ]
    .filter(Boolean)
    .join("\n\n")
    .trim()

  const nonSystem = (messages || []).filter((m) => m && m.role !== "system" && m.role !== "developer")
  const chunks = []
  for (const m of nonSystem) {
    const label = m.role === "assistant" ? "Assistant" : m.role === "tool" ? "Tool Result" : "User"
    const body = serializeOpenAIMessage(m)
    if (body) chunks.push(`${label}: ${body}`)
  }
  const userBlock = clipPrompt(chunks.join("\n\n"), Math.max(1000, MAX_TOTAL_CHARS - systemBlock.length - 2), {
    tail: true,
  })
  return systemBlock ? `${systemBlock}\n\n${userBlock}` : userBlock
}

function buildFollowUpPrompt(messages) {
  const nonSystem = (messages || []).filter((m) => m && m.role !== "system" && m.role !== "developer")
  if (nonSystem.length === 0) return ""
  // Gather trailing user/tool messages since the last assistant message
  const trailing = []
  for (let i = nonSystem.length - 1; i >= 0; i--) {
    if (nonSystem[i].role === "assistant") break
    trailing.unshift(nonSystem[i])
  }
  if (trailing.length === 0) return serializeOpenAIMessage(nonSystem[nonSystem.length - 1])
  return clipPrompt(trailing.map(serializeOpenAIMessage).filter(Boolean).join("\n\n"), MAX_TOTAL_CHARS, { tail: true })
}

function errorJsonResponse({ status, type, message, protocol = "openai" }) {
  const safeMsg = redactSecrets(message || "Arena upstream error")
  const body =
    protocol === "anthropic"
      ? { type: "error", error: { type: type || "api_error", message: safeMsg } }
      : { error: { message: safeMsg, type: type || "api_error", code: type || "api_error" } }
  return new Response(JSON.stringify(body), {
    status: status || 502,
    headers: { "content-type": "application/json; charset=utf-8" },
  })
}

function formatCitationsFooter(citations) {
  if (!Array.isArray(citations) || citations.length === 0) return ""
  const seen = new Set()
  const lines = []
  for (const c of citations) {
    const url = String(c?.url || c?.link || "").trim()
    if (!url || seen.has(url)) continue
    seen.add(url)
    const title = String(c?.title || url).trim()
    lines.push(`- [${title}](${url})`)
  }
  return lines.length ? `\n\nSources:\n${lines.join("\n")}` : ""
}

function isChromiumPageReloadError(err) {
  const msg = String(err?.message || err || "")
  return /page reloaded in background Chromium|Cannot find default execution context|Execution context was destroyed/i.test(msg)
}

export function createArenaClient({
  origin = ARENA_ORIGIN,
  fetchImpl = globalThis.fetch,
  modelCatalog,
  getChromiumTransport = () => null,
  getTransportMode = () => "auto",
  getToolBridgeEnabled = () => true,
  getBattleFreeEnabled = () => true,
  battleFreeTurns = DEFAULT_BID_DODGE_TURNS,
  providerId = "arena",
  userAgent = DEFAULT_USER_AGENT,
} = {}) {
  const baseOrigin = String(origin || ARENA_ORIGIN).replace(/\/+$/, "")
  const sessions = new Map()

  function rememberSession(key, entry) {
    if (sessions.size >= MAX_SESSIONS) {
      const oldestKey = sessions.keys().next().value
      if (oldestKey !== undefined) sessions.delete(oldestKey)
    }
    sessions.set(key, entry)
  }

  function makeSessionKey({ accountKey, modelId, messages }) {
    const firstUser = (messages || []).find((m) => m && m.role === "user")
    const firstText = extractTextFromContent(firstUser?.content).slice(0, 200)
    const hash = crypto.createHash("sha256").update(`${accountKey}|${modelId}|${firstText}`).digest("hex").slice(0, 16)
    return `${accountKey}:${modelId}:${hash}`
  }

  async function sendUpstream({
    url,
    payload,
    authState,
    signal,
    forceFreshRecaptcha = false,
  }) {
    const mode = String(getTransportMode?.() || "auto").toLowerCase()
    const chromium = mode !== "node" ? getChromiumTransport?.() : null

    if (chromium) {
      // Make sure the background page is signed in with this account's cookies before
      // minting the reCAPTCHA token: a page loaded before the cookies were written can
      // keep a stale signed-out state that arena.ai rejects.
      if (typeof chromium.ensureAuthPage === "function") {
        await chromium
          .ensureAuthPage(authState.token, authState.extraCookies || {}, { signal })
          .catch(() => "")
      }
      // reCAPTCHA doesn't depend on the account, so mint it before taking the per-account
      // cookie lock and keep the lock as short as possible.
      let recaptchaToken = authState.recaptchaToken || ""
      if (!recaptchaToken || forceFreshRecaptcha) {
        recaptchaToken = await chromium.mintRecaptchaV3Token({
          force: forceFreshRecaptcha,
          signal,
        })
      }
      const bodyPayload = { ...payload, recaptchaV3Token: recaptchaToken }
      const init = {
        method: "POST",
        headers: {
          "content-type": "text/plain;charset=UTF-8",
          accept: "*/*",
        },
        body: JSON.stringify(bodyPayload),
        signal,
      }
      if (typeof chromium.fetchWithAuth === "function") {
        return chromium.fetchWithAuth(url, init, {
          token: authState.token,
          extraCookies: authState.extraCookies || {},
          // arena.ai refreshed the session inside the browser: keep the new token so the
          // retired one is never sent again (that would revoke the login session).
          onTokenRotated: async (newToken) => {
            authState.token = newToken
            await authState.onTokenRotated?.(newToken)
          },
        })
      }
      await chromium.syncAuthCookies(authState.token, authState.extraCookies || {}, { signal })
      return chromium.fetch(url, init)
    }

    // Direct Node / Bun HTTP transport
    const bodyPayload = { ...payload, recaptchaV3Token: authState.recaptchaToken || "" }
    const headers = {
      Accept: "*/*",
      "Content-Type": "text/plain;charset=UTF-8",
      Origin: baseOrigin,
      Referer: `${baseOrigin}/?mode=direct`,
      "User-Agent": userAgent,
    }
    const cookieHeader = buildArenaCookieHeader(authState.token, authState.extraCookies || {})
    if (cookieHeader) headers.Cookie = cookieHeader

    const init = {
      method: "POST",
      headers,
      body: JSON.stringify(bodyPayload),
      signal,
    }

    let resp = await fetchImpl(url, init)
    if (
      fetchImpl === globalThis.fetch &&
      !hasProxyEnv() &&
      resp.status === 403 &&
      String(resp.headers.get("content-type") || "").toLowerCase().includes("text/html")
    ) {
      const preview = await resp.text().catch(() => "")
      if (isCloudflareChallenge(resp.status, resp.headers.get("content-type"), preview)) {
        resp = await fetchViaNodeHttp(url, init)
      } else {
        resp = new Response(preview, { status: resp.status, headers: resp.headers })
      }
    }
    return resp
  }

  /**
   * Executes one Arena evaluation request and returns `{ firstEvents, iterator, sessionInfo, model }`
   * or an error `Response`. Waiting for the first event guarantees we never return HTTP 200 SSE
   * when Arena immediately emits an `a3:` error.
   */
  async function openArenaStream({
    protocol,
    requestedModel,
    systemText,
    messages,
    tools,
    toolChoice,
    resolveAuth,
    signal,
  }) {
    const model = modelCatalog
      ? await modelCatalog.resolveModel(requestedModel, { providerId, signal })
      : { id: requestedModel || "claude-opus-5.5-high", upstreamId: requestedModel || "claude-opus-5.5-high", modality: "chat" }

    const toolBridgeOn = Boolean(getToolBridgeEnabled?.()) && Array.isArray(tools) && tools.length > 0
    const normalizedTools = toolBridgeOn ? normalizeTools(tools) : []
    const toolSection = toolBridgeOn
      ? buildToolPromptSection(tools, toolChoice, { maxChars: MAX_TOOL_CHARS })
      : ""
    const nonSystemMessages = (messages || []).filter((m) => m && m.role !== "system" && m.role !== "developer")

    let authState = await resolveAuth({ forceRefresh: false, signal })
    if (!authState?.token) {
      return {
        errorResponse: errorJsonResponse({
          status: 401,
          type: "authentication_error",
          message: "Arena account is not signed in. Sign in via Browser Login, Email/Password, or Cookie.",
          protocol,
        }),
      }
    }

    const accountKey = authState.accountId || crypto.createHash("sha256").update(authState.token).digest("hex").slice(0, 12)
    const sessionKey = makeSessionKey({ accountKey, modelId: model.id, messages: nonSystemMessages })
    const existingSession = sessions.get(sessionKey)
    const canReuseSession =
      Boolean(existingSession) &&
      nonSystemMessages.length > existingSession.messageCount &&
      !toolBridgeOn // Re-send full context when tool definitions may change between turns

    const buildAttempt = (freshIds = false) => {
      const useExisting = canReuseSession && !freshIds
      const convId = useExisting
        ? existingSession.sessionId
        : getBattleFreeEnabled?.()
          ? pickDirectBattleSafeSessionId({ targetTurns: battleFreeTurns }).sessionId
          : uuid7()

      const url = useExisting
        ? `${baseOrigin}${POST_EVALUATION_PATH}/${convId}`
        : `${baseOrigin}${CREATE_EVALUATION_PATH}`

      const prompt = useExisting
        ? buildFollowUpPrompt(nonSystemMessages)
        : buildFullPrompt({ systemText, messages: nonSystemMessages, toolSection })

      const payload = {
        id: convId,
        ...(useExisting ? {} : { mode: "direct-battle" }),
        modelAId: model.upstreamId,
        userMessageId: uuid7(),
        modelAMessageId: uuid7(),
        userMessage: {
          content: prompt,
          experimental_attachments: [],
          metadata: {},
        },
        modality: model.modality || "chat",
      }
      return { url, payload, convId, useExisting }
    }

    let attempt = buildAttempt(false)
    let retriedAuth = false
    let retriedRecaptcha = false
    let retriedRecaptchaPage = false
    let retriedPageReload = false
    let retriedCloudflare = false

    // Recovery chain for a rejected reCAPTCHA: first retry with a fresh v3 token, then
    // reload the background arena.ai tab (dropping any stale signed-out/challenged page
    // state) and retry with a fresh token once more. Returns true when a retry was queued.
    const recoverRecaptcha = async () => {
      if (!retriedRecaptcha) {
        retriedRecaptcha = true
        attempt = buildAttempt(true)
        return true
      }
      if (!retriedRecaptchaPage) {
        retriedRecaptchaPage = true
        const mode = String(getTransportMode?.() || "auto").toLowerCase()
        const chromium = mode !== "node" ? getChromiumTransport?.() : null
        if (chromium && typeof chromium.recheckPage === "function") {
          const reloaded = await chromium.recheckPage({ signal }).catch(() => false)
          if (reloaded) {
            attempt = buildAttempt(true)
            return true
          }
        }
      }
      return false
    }

    while (true) {
      let resp
      try {
        resp = await sendUpstream({
          url: attempt.url,
          payload: attempt.payload,
          authState,
          signal,
          forceFreshRecaptcha: retriedRecaptcha,
        })
      } catch (err) {
        // The background arena.ai tab reloaded (Cloudflare re-check / redirect) before the
        // upstream answered: nothing reached the client yet, so one transparent retry is safe.
        if (!retriedPageReload && !signal?.aborted && isChromiumPageReloadError(err)) {
          retriedPageReload = true
          continue
        }
        return {
          errorResponse: errorJsonResponse({
            status: 503,
            type: "service_unavailable",
            message: err?.message || "Failed to connect to arena.ai",
            protocol,
          }),
        }
      }

      if (!resp.ok) {
        const ct = resp.headers.get("content-type") || ""
        const text = await resp.text().catch(() => "")
        if (resp.status === 401 && !retriedAuth) {
          retriedAuth = true
          const refreshed = await resolveAuth({ forceRefresh: true, signal }).catch(() => null)
          if (refreshed?.token) {
            authState = refreshed
            attempt = buildAttempt(true)
            continue
          }
        }
        if (resp.status === 403 && text.toLowerCase().includes("recaptcha")) {
          if (await recoverRecaptcha()) continue
          return {
            errorResponse: errorJsonResponse({
              ...explainRecaptchaBlock({ detail: text }),
              protocol,
            }),
          }
        }
        if (isCloudflareChallenge(resp.status, ct, text)) {
          const mode = String(getTransportMode?.() || "auto").toLowerCase()
          const chromium = mode !== "node" ? getChromiumTransport?.() : null
          if (chromium && !retriedCloudflare && typeof chromium.recheckPage === "function") {
            retriedCloudflare = true
            const reloaded = await chromium.recheckPage({ signal }).catch(() => false)
            if (reloaded) {
              // Cloudflare needs a moment to settle the new clearance before the retry.
              await new Promise((r) => setTimeout(r, 1200))
              attempt = buildAttempt(true)
              continue
            }
          }
          return {
            errorResponse: errorJsonResponse({
              ...explainCloudflareBlock({ status: resp.status, viaChromium: Boolean(chromium) }),
              protocol,
            }),
          }
        }
        const classified =
          resp.status === 429
            ? { status: 429, type: "rate_limit_error", message: text || "Arena rate limit exceeded (429)" }
            : resp.status === 401 || resp.status === 403
              ? { status: resp.status, type: "authentication_error", message: text || `Arena auth rejected (${resp.status})` }
              : resp.status === 503
                ? { status: 503, type: "service_unavailable", message: text || "Arena model unavailable (503)" }
                : { status: resp.status || 502, type: "api_error", message: text || `Arena error (${resp.status})` }
        return { errorResponse: errorJsonResponse({ ...explainArenaError(classified, model), protocol }) }
      }

      // Peek first meaningful event(s) so immediate `a3:` errors become real HTTP errors
      const lineIter = iterateStreamLines(resp.body)[Symbol.asyncIterator]()
      const bufferedEvents = []
      let immediateError = null

      while (true) {
        const next = await lineIter.next()
        if (next.done) break
        const evts = parseArenaStreamLine(next.value)
        if (evts.length === 0) continue
        const errEvt = evts.find((e) => e.kind === "error")
        if (errEvt && bufferedEvents.length === 0) {
          immediateError = errEvt.value
          break
        }
        bufferedEvents.push(...evts)
        if (bufferedEvents.some((e) => e.kind === "content" || e.kind === "reasoning" || e.kind === "finish")) {
          break
        }
      }

      if (immediateError !== null) {
        const classified = classifyUpstreamError(immediateError)
        if (classified.status === 401 && !retriedAuth) {
          retriedAuth = true
          const refreshed = await resolveAuth({ forceRefresh: true, signal }).catch(() => null)
          if (refreshed?.token) {
            authState = refreshed
            attempt = buildAttempt(true)
            continue
          }
        }
        if (classified.status === 403 && String(classified.message || "").toLowerCase().includes("recaptcha")) {
          if (await recoverRecaptcha()) continue
          return {
            errorResponse: errorJsonResponse({
              ...explainRecaptchaBlock({ detail: classified.message }),
              protocol,
            }),
          }
        }
        return { errorResponse: errorJsonResponse({ ...explainArenaError(classified, model), protocol }) }
      }

      rememberSession(sessionKey, {
        sessionId: attempt.convId,
        messageCount: nonSystemMessages.length + 1,
        updatedAt: Date.now(),
      })

      return {
        model,
        bufferedEvents,
        lineIter,
        toolBridgeOn,
        allowedToolNames: normalizedTools.map((t) => t.name),
      }
    }
  }

  async function handleOpenAIChat(body, resolveAuth, { signal } = {}) {
    const messages = Array.isArray(body?.messages) ? body.messages : []
    const systemText = messages
      .filter((m) => m && (m.role === "system" || m.role === "developer"))
      .map((m) => extractTextFromContent(m.content))
      .filter(Boolean)
      .join("\n\n")

    const opened = await openArenaStream({
      protocol: "openai",
      requestedModel: body?.model,
      systemText,
      messages,
      tools: body?.tools,
      toolChoice: body?.tool_choice,
      resolveAuth,
      signal,
    })
    if (opened.errorResponse) return opened.errorResponse

    const { model, bufferedEvents, lineIter, toolBridgeOn, allowedToolNames } = opened
    const completionId = `chatcmpl-${crypto.randomBytes(12).toString("hex")}`
    const created = Math.floor(Date.now() / 1000)
    const splitter = toolBridgeOn ? createToolCallSplitter(allowedToolNames) : null

    if (body?.stream === true) {
      const encoder = new TextEncoder()
      let toolCallIdx = 0
      let sawToolCall = false
      const citations = []

      const emitChunk = (controller, delta, finishReason = null) => {
        const chunk = {
          id: completionId,
          object: "chat.completion.chunk",
          created,
          model: model.id,
          choices: [{ index: 0, delta, finish_reason: finishReason }],
        }
        controller.enqueue(encoder.encode(`data: ${JSON.stringify(chunk)}\n\n`))
      }

      const processEvents = (controller, evts) => {
        for (const evt of evts) {
          if (evt.kind === "reasoning") {
            emitChunk(controller, { reasoning_content: evt.value })
          } else if (evt.kind === "content") {
            if (splitter) {
              for (const item of splitter.push(evt.value)) {
                if (item.type === "text") {
                  emitChunk(controller, { content: item.text })
                } else if (item.type === "tool_call") {
                  sawToolCall = true
                  emitChunk(controller, {
                    tool_calls: [
                      {
                        index: toolCallIdx++,
                        id: item.call.id,
                        type: "function",
                        function: {
                          name: item.call.name,
                          arguments: JSON.stringify(item.call.arguments || {}),
                        },
                      },
                    ],
                  })
                }
              }
            } else {
              emitChunk(controller, { content: evt.value })
            }
          } else if (evt.kind === "citation") {
            citations.push(...evt.value)
          }
        }
      }

      const sseStream = new ReadableStream({
        async start(controller) {
          try {
            emitChunk(controller, { role: "assistant", content: "" })
            processEvents(controller, bufferedEvents)
            while (true) {
              const next = await lineIter.next()
              if (next.done) break
              processEvents(controller, parseArenaStreamLine(next.value))
            }
            if (splitter) {
              for (const item of splitter.flush()) {
                if (item.type === "text") emitChunk(controller, { content: item.text })
              }
            }
            const footer = formatCitationsFooter(citations)
            if (footer) emitChunk(controller, { content: footer })
            emitChunk(controller, {}, sawToolCall ? "tool_calls" : "stop")
            controller.enqueue(encoder.encode("data: [DONE]\n\n"))
            controller.close()
          } catch (err) {
            controller.error(err)
          }
        },
      })

      return new Response(sseStream, {
        status: 200,
        headers: {
          "content-type": "text/event-stream; charset=utf-8",
          "cache-control": "no-cache",
        },
      })
    }

    // Non-streaming aggregation
    let content = ""
    let reasoning = ""
    const toolCalls = []
    const citations = []

    const consume = (evts) => {
      for (const evt of evts) {
        if (evt.kind === "reasoning") reasoning += evt.value
        else if (evt.kind === "content") {
          if (splitter) {
            for (const item of splitter.push(evt.value)) {
              if (item.type === "text") content += item.text
              else if (item.type === "tool_call") toolCalls.push(item.call)
            }
          } else {
            content += evt.value
          }
        } else if (evt.kind === "citation") citations.push(...evt.value)
      }
    }

    consume(bufferedEvents)
    while (true) {
      const next = await lineIter.next()
      if (next.done) break
      consume(parseArenaStreamLine(next.value))
    }
    if (splitter) {
      for (const item of splitter.flush()) {
        if (item.type === "text") content += item.text
      }
    }
    content += formatCitationsFooter(citations)

    const message = {
      role: "assistant",
      content: content || (toolCalls.length > 0 ? null : ""),
      ...(reasoning ? { reasoning_content: reasoning } : {}),
      ...(toolCalls.length > 0
        ? {
            tool_calls: toolCalls.map((c) => ({
              id: c.id,
              type: "function",
              function: { name: c.name, arguments: JSON.stringify(c.arguments || {}) },
            })),
          }
        : {}),
    }

    return new Response(
      JSON.stringify({
        id: completionId,
        object: "chat.completion",
        created,
        model: model.id,
        choices: [
          {
            index: 0,
            message,
            finish_reason: toolCalls.length > 0 ? "tool_calls" : "stop",
          },
        ],
        usage: { prompt_tokens: 0, completion_tokens: 0, total_tokens: 0 },
      }),
      {
        status: 200,
        headers: { "content-type": "application/json; charset=utf-8" },
      },
    )
  }

  async function handleAnthropicMessages(body, resolveAuth, { signal } = {}) {
    const systemText = extractTextFromContent(body?.system)
    const messages = Array.isArray(body?.messages) ? body.messages : []

    const opened = await openArenaStream({
      protocol: "anthropic",
      requestedModel: body?.model,
      systemText,
      messages,
      tools: body?.tools,
      toolChoice: body?.tool_choice,
      resolveAuth,
      signal,
    })
    if (opened.errorResponse) return opened.errorResponse

    const { model, bufferedEvents, lineIter, toolBridgeOn, allowedToolNames } = opened
    const msgId = `msg_${crypto.randomBytes(12).toString("hex")}`
    const splitter = toolBridgeOn ? createToolCallSplitter(allowedToolNames) : null

    if (body?.stream === true) {
      const encoder = new TextEncoder()
      let blockIndex = 0
      let openBlockType = null
      let sawToolUse = false
      const citations = []

      const sendEvent = (controller, eventName, data) => {
        controller.enqueue(encoder.encode(`event: ${eventName}\ndata: ${JSON.stringify(data)}\n\n`))
      }

      const closeOpenBlock = (controller) => {
        if (openBlockType !== null) {
          sendEvent(controller, "content_block_stop", { type: "content_block_stop", index: blockIndex })
          blockIndex += 1
          openBlockType = null
        }
      }

      const ensureBlock = (controller, kind) => {
        if (openBlockType === kind) return
        closeOpenBlock(controller)
        openBlockType = kind
        if (kind === "thinking") {
          sendEvent(controller, "content_block_start", {
            type: "content_block_start",
            index: blockIndex,
            content_block: { type: "thinking", thinking: "" },
          })
        } else {
          sendEvent(controller, "content_block_start", {
            type: "content_block_start",
            index: blockIndex,
            content_block: { type: "text", text: "" },
          })
        }
      }

      const emitToolUse = (controller, call) => {
        closeOpenBlock(controller)
        sawToolUse = true
        sendEvent(controller, "content_block_start", {
          type: "content_block_start",
          index: blockIndex,
          content_block: { type: "tool_use", id: call.id, name: call.name, input: {} },
        })
        sendEvent(controller, "content_block_delta", {
          type: "content_block_delta",
          index: blockIndex,
          delta: { type: "input_json_delta", partial_json: JSON.stringify(call.arguments || {}) },
        })
        sendEvent(controller, "content_block_stop", { type: "content_block_stop", index: blockIndex })
        blockIndex += 1
      }

      const processEvents = (controller, evts) => {
        for (const evt of evts) {
          if (evt.kind === "reasoning") {
            ensureBlock(controller, "thinking")
            sendEvent(controller, "content_block_delta", {
              type: "content_block_delta",
              index: blockIndex,
              delta: { type: "thinking_delta", thinking: evt.value },
            })
          } else if (evt.kind === "content") {
            if (splitter) {
              for (const item of splitter.push(evt.value)) {
                if (item.type === "text") {
                  ensureBlock(controller, "text")
                  sendEvent(controller, "content_block_delta", {
                    type: "content_block_delta",
                    index: blockIndex,
                    delta: { type: "text_delta", text: item.text },
                  })
                } else if (item.type === "tool_call") {
                  emitToolUse(controller, item.call)
                }
              }
            } else {
              ensureBlock(controller, "text")
              sendEvent(controller, "content_block_delta", {
                type: "content_block_delta",
                index: blockIndex,
                delta: { type: "text_delta", text: evt.value },
              })
            }
          } else if (evt.kind === "citation") {
            citations.push(...evt.value)
          }
        }
      }

      const sseStream = new ReadableStream({
        async start(controller) {
          try {
            sendEvent(controller, "message_start", {
              type: "message_start",
              message: {
                id: msgId,
                type: "message",
                role: "assistant",
                model: model.id,
                content: [],
                stop_reason: null,
                stop_sequence: null,
                usage: { input_tokens: 0, output_tokens: 0 },
              },
            })
            processEvents(controller, bufferedEvents)
            while (true) {
              const next = await lineIter.next()
              if (next.done) break
              processEvents(controller, parseArenaStreamLine(next.value))
            }
            if (splitter) {
              for (const item of splitter.flush()) {
                if (item.type === "text") {
                  ensureBlock(controller, "text")
                  sendEvent(controller, "content_block_delta", {
                    type: "content_block_delta",
                    index: blockIndex,
                    delta: { type: "text_delta", text: item.text },
                  })
                }
              }
            }
            const footer = formatCitationsFooter(citations)
            if (footer) {
              ensureBlock(controller, "text")
              sendEvent(controller, "content_block_delta", {
                type: "content_block_delta",
                index: blockIndex,
                delta: { type: "text_delta", text: footer },
              })
            }
            closeOpenBlock(controller)
            sendEvent(controller, "message_delta", {
              type: "message_delta",
              delta: { stop_reason: sawToolUse ? "tool_use" : "end_turn", stop_sequence: null },
              usage: { output_tokens: 0 },
            })
            sendEvent(controller, "message_stop", { type: "message_stop" })
            controller.close()
          } catch (err) {
            controller.error(err)
          }
        },
      })

      return new Response(sseStream, {
        status: 200,
        headers: {
          "content-type": "text/event-stream; charset=utf-8",
          "cache-control": "no-cache",
        },
      })
    }

    // Non-streaming Anthropic JSON
    let text = ""
    let thinking = ""
    const toolUses = []
    const citations = []

    const consume = (evts) => {
      for (const evt of evts) {
        if (evt.kind === "reasoning") thinking += evt.value
        else if (evt.kind === "content") {
          if (splitter) {
            for (const item of splitter.push(evt.value)) {
              if (item.type === "text") text += item.text
              else if (item.type === "tool_call") toolUses.push(item.call)
            }
          } else {
            text += evt.value
          }
        } else if (evt.kind === "citation") citations.push(...evt.value)
      }
    }

    consume(bufferedEvents)
    while (true) {
      const next = await lineIter.next()
      if (next.done) break
      consume(parseArenaStreamLine(next.value))
    }
    if (splitter) {
      for (const item of splitter.flush()) {
        if (item.type === "text") text += item.text
      }
    }
    text += formatCitationsFooter(citations)

    const contentBlocks = []
    if (thinking) contentBlocks.push({ type: "thinking", thinking })
    if (text) contentBlocks.push({ type: "text", text })
    for (const c of toolUses) {
      contentBlocks.push({ type: "tool_use", id: c.id, name: c.name, input: c.arguments || {} })
    }

    return new Response(
      JSON.stringify({
        id: msgId,
        type: "message",
        role: "assistant",
        model: model.id,
        content: contentBlocks,
        stop_reason: toolUses.length > 0 ? "tool_use" : "end_turn",
        stop_sequence: null,
        usage: { input_tokens: 0, output_tokens: 0 },
      }),
      {
        status: 200,
        headers: { "content-type": "application/json; charset=utf-8" },
      },
    )
  }

  /**
   * Standard fetch-compatible handler for Magpie `auth.loader().fetch`, supporting
   * `/v1/chat/completions`, `/v1/messages`, and `/v1/models`.
   */
  function createProviderFetch(resolveAuth) {
    return async (reqInput, init = {}) => {
      const urlStr = typeof reqInput === "string" ? reqInput : reqInput?.url || ""
      const pathname = (() => {
        try {
          return new URL(urlStr, "https://arena.local").pathname
        } catch {
          return urlStr
        }
      })()

      if (pathname.endsWith("/models") && (init.method || "GET").toUpperCase() === "GET") {
        const list = modelCatalog ? await modelCatalog.refresh({ signal: init.signal }) : []
        return new Response(
          JSON.stringify({
            object: "list",
            data: list.map((m) => ({ id: m.id, object: "model", owned_by: m.organization || "arena" })),
          }),
          { status: 200, headers: { "content-type": "application/json; charset=utf-8" } },
        )
      }

      let rawBody = init.body
      if (rawBody === undefined && reqInput && typeof reqInput.text === "function") {
        rawBody = await reqInput.text()
      }
      let parsedBody = {}
      if (typeof rawBody === "string" && rawBody.trim()) {
        try {
          parsedBody = JSON.parse(rawBody)
        } catch {
          return errorJsonResponse({
            status: 400,
            type: "invalid_request_error",
            message: "Invalid JSON request body.",
            protocol: pathname.includes("/messages") ? "anthropic" : "openai",
          })
        }
      }

      if (pathname.includes("/messages")) {
        return handleAnthropicMessages(parsedBody, resolveAuth, { signal: init.signal })
      }
      return handleOpenAIChat(parsedBody, resolveAuth, { signal: init.signal })
    }
  }

  return {
    handleOpenAIChat,
    handleAnthropicMessages,
    createProviderFetch,
  }
}
