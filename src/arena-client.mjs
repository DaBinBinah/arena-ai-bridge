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
import { classifyUpstreamError, explainArenaError, iterateStreamLines, parseArenaStreamLine } from "./stream-parse.mjs"
import { buildToolPromptSection, createToolCallSplitter, normalizeTools } from "./tool-bridge.mjs"
import { DEFAULT_BID_DODGE_TURNS, pickDirectBattleSafeSessionId, uuid7 } from "./uuid7.mjs"

export const CREATE_EVALUATION_PATH = "/nextjs-api/stream/create-evaluation"
export const POST_EVALUATION_PATH = "/nextjs-api/stream/post-to-evaluation"

const MAX_SESSIONS = 128
const CHROMIUM_COOLDOWN_MS = 5 * 60 * 1000
const MAX_ATTACHMENTS = 10
const MAX_ATTACHMENT_BYTES = 15 * 1024 * 1024
const MAX_TOTAL_ATTACHMENT_BYTES = 40 * 1024 * 1024
const ATTACHMENT_SIGNED_URL_TTL_MS = 30 * 60 * 1000
const MAX_ATTACHMENT_CACHE = 64
const IMAGE_EXTENSIONS = {
  "image/png": "png",
  "image/jpeg": "jpg",
  "image/jpg": "jpg",
  "image/webp": "webp",
  "image/gif": "gif",
  "image/svg+xml": "svg",
  "image/bmp": "bmp",
  "image/avif": "avif",
}

function extractImageRefsFromContent(content, out) {
  if (!Array.isArray(content)) return
  for (const block of content) {
    if (!block || typeof block !== "object") continue
    if (block.type === "image_url") {
      const raw = block.image_url
      const url = typeof raw === "string" ? raw : raw?.url
      if (url) out.push({ url: String(url) })
    } else if (block.type === "input_image") {
      const raw = block.image_url ?? block.url
      const url = typeof raw === "string" ? raw : raw?.url
      if (url) out.push({ url: String(url) })
    } else if (block.type === "image") {
      const src = block.source && typeof block.source === "object" ? block.source : null
      if (src?.type === "base64" && src.data) {
        out.push({ data: String(src.data), mimeType: String(src.media_type || src.mime_type || "image/png") })
      } else if (src?.type === "url" && src.url) {
        out.push({ url: String(src.url) })
      } else if (typeof block.image_url === "string") {
        out.push({ url: block.image_url })
      } else if (block.image_url?.url) {
        out.push({ url: String(block.image_url.url) })
      }
    } else if (block.type === "tool_result" && block.content) {
      extractImageRefsFromContent(block.content, out)
    }
  }
}

function collectImageRefs(messages) {
  const out = []
  for (const m of messages || []) {
    if (!m || typeof m !== "object") continue
    if (m.role === "system" || m.role === "developer") continue
    extractImageRefsFromContent(m.content, out)
  }
  return out
}

function parseDataUrl(url) {
  const match = /^data:([^;,]*)((?:;[^,]*)*?),(.*)$/s.exec(String(url || ""))
  if (!match) return null
  const meta = match[2] || ""
  const mimeType = (match[1] || "application/octet-stream").trim().toLowerCase()
  const isBase64 = /;base64(?:;|$)/i.test(meta)
  try {
    const bytes = isBase64
      ? Buffer.from(match[3] || "", "base64")
      : Buffer.from(decodeURIComponent(match[3] || ""), "utf8")
    return { mimeType, bytes }
  } catch {
    return null
  }
}

function extensionForMime(mimeType) {
  const clean = String(mimeType || "").toLowerCase().split(";")[0].trim()
  if (IMAGE_EXTENSIONS[clean]) return IMAGE_EXTENSIONS[clean]
  const sub = clean.split("/")[1] || "img"
  return sub.replace(/[^a-z0-9]/gi, "") || "img"
}

function toOpenAIUsage(usage) {
  const prompt = Number(usage?.promptTokens) || 0
  const completion = Number(usage?.completionTokens) || 0
  return {
    prompt_tokens: prompt,
    completion_tokens: completion,
    total_tokens: Number(usage?.totalTokens) || prompt + completion,
  }
}

function toAnthropicUsage(usage) {
  return {
    input_tokens: Number(usage?.promptTokens) || 0,
    output_tokens: Number(usage?.completionTokens) || 0,
  }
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

function buildFullPrompt({ systemText, messages, toolSection }) {
  const chunks = []
  const combinedSystem = [systemText, toolSection].filter(Boolean).join("\n\n").trim()
  if (combinedSystem) {
    chunks.push(`[System Instructions]\n${combinedSystem}`)
  }

  const nonSystem = (messages || []).filter((m) => m && m.role !== "system" && m.role !== "developer")
  if (nonSystem.length === 1 && nonSystem[0].role === "user") {
    const body = serializeOpenAIMessage(nonSystem[0])
    if (body) chunks.push(body)
    return chunks.join("\n\n")
  }

  for (const m of nonSystem) {
    const label = m.role === "assistant" ? "Assistant" : m.role === "tool" ? "Tool Result" : "User"
    const body = serializeOpenAIMessage(m)
    if (body) chunks.push(`${label}: ${body}`)
  }
  return chunks.join("\n\n")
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
  return trailing.map(serializeOpenAIMessage).filter(Boolean).join("\n\n")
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
  const attachmentCache = new Map()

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

  let chromiumCooldownUntil = 0

  async function sendUpstream({
    url,
    payload,
    authState,
    signal,
    forceFreshRecaptcha = false,
  }) {
    const mode = String(getTransportMode?.() || "auto").toLowerCase()
    // In auto mode, after a transport failure (e.g. Cloudflare challenge in the background
    // browser) skip Chromium for a while so requests do not pay the page-load timeout each time.
    const useChromium = mode !== "node" && (mode !== "auto" || Date.now() >= chromiumCooldownUntil)
    const chromium = useChromium ? getChromiumTransport?.() : null

    if (chromium) {
      try {
        await chromium.syncAuthCookies(authState.token, authState.extraCookies || {}, { signal })
        let recaptchaToken = authState.recaptchaToken || ""
        if (!recaptchaToken || forceFreshRecaptcha) {
          recaptchaToken = await chromium.mintRecaptchaV3Token({
            force: forceFreshRecaptcha,
            signal,
          })
        }
        const bodyPayload = { ...payload, recaptchaV3Token: recaptchaToken }
        return await chromium.fetch(url, {
          method: "POST",
          headers: {
            "content-type": "text/plain;charset=UTF-8",
            accept: "*/*",
          },
          body: JSON.stringify(bodyPayload),
          signal,
        })
      } catch (err) {
        // Forced Chromium mode surfaces the error; auto mode falls back to direct HTTP.
        if (mode !== "auto" || signal?.aborted) throw err
        chromiumCooldownUntil = Date.now() + CHROMIUM_COOLDOWN_MS
      }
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

  async function postArenaApi(pathname, jsonBody, { authState, signal }) {
    const url = `${baseOrigin}${pathname}`
    const mode = String(getTransportMode?.() || "auto").toLowerCase()
    const useChromium = mode !== "node" && (mode !== "auto" || Date.now() >= chromiumCooldownUntil)
    const chromium = useChromium ? getChromiumTransport?.() : null
    const body = JSON.stringify(jsonBody ?? {})
    if (chromium) {
      try {
        await chromium.syncAuthCookies(authState.token, authState.extraCookies || {}, { signal })
        const resp = await chromium.fetch(url, {
          method: "POST",
          headers: { "content-type": "application/json", accept: "application/json" },
          body,
          signal,
        })
        if (!resp.ok) {
          const text = await resp.text().catch(() => "")
          throw new Error(
            `arena.ai ${pathname} failed (${resp.status})${text ? `: ${text.slice(0, 160)}` : ""}`,
          )
        }
        return await resp.json()
      } catch (err) {
        if (mode !== "auto" || signal?.aborted) throw err
        chromiumCooldownUntil = Date.now() + CHROMIUM_COOLDOWN_MS
      }
    }
    const headers = {
      Accept: "application/json",
      "Content-Type": "application/json",
      Origin: baseOrigin,
      Referer: `${baseOrigin}/?mode=direct`,
      "User-Agent": userAgent,
    }
    const cookieHeader = buildArenaCookieHeader(authState.token, authState.extraCookies || {})
    if (cookieHeader) headers.Cookie = cookieHeader
    const init = { method: "POST", headers, body, signal }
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
    if (!resp.ok) {
      const text = await resp.text().catch(() => "")
      throw new Error(
        `arena.ai ${pathname} failed (${resp.status})${text ? `: ${text.slice(0, 160)}` : ""}`,
      )
    }
    return await resp.json()
  }

  async function loadImageBytes(ref, { chromium, signal }) {
    if (ref.data) {
      const mimeType = String(ref.mimeType || "image/png").toLowerCase()
      const bytes = Buffer.from(String(ref.data), "base64")
      if (!bytes.length) throw new Error("empty image data")
      return { bytes, mimeType: mimeType.startsWith("image/") ? mimeType : "image/png" }
    }
    const url = String(ref.url || "")
    if (!url) throw new Error("image reference has no URL")
    const dataUrl = parseDataUrl(url)
    if (dataUrl) {
      if (!dataUrl.bytes.length) throw new Error("empty image data")
      return {
        bytes: dataUrl.bytes,
        mimeType: dataUrl.mimeType.startsWith("image/") ? dataUrl.mimeType : "image/png",
      }
    }
    let resp = null
    let lastErr = null
    try {
      resp = await fetchImpl(url, { method: "GET", signal })
      if (!resp.ok) throw new Error(`image download failed (${resp.status})`)
    } catch (err) {
      lastErr = err
      resp = null
    }
    if (!resp && chromium) {
      try {
        resp = await chromium.fetch(url, { method: "GET", signal })
        if (!resp.ok) throw new Error(`image download failed (${resp.status})`)
      } catch (err) {
        lastErr = err
        resp = null
      }
    }
    if (!resp) throw lastErr || new Error("image download failed")
    const bytes = Buffer.from(await resp.arrayBuffer())
    if (!bytes.length) throw new Error("empty image data")
    const headerType = String(resp.headers?.get?.("content-type") || "")
      .split(";")[0]
      .trim()
      .toLowerCase()
    return { bytes, mimeType: headerType.startsWith("image/") ? headerType : "image/png" }
  }

  async function uploadArenaImage(img, { authState, signal }) {
    const hash = crypto.createHash("sha256").update(img.bytes).digest("hex")
    const now = Date.now()
    let entry = attachmentCache.get(hash)
    if (!entry) {
      const fileName = `image-${hash.slice(0, 12)}.${extensionForMime(img.mimeType)}`
      const gen = await postArenaApi(
        "/api/storage/generate-upload-url",
        { fileName, contentType: img.mimeType },
        { authState, signal },
      )
      if (!gen?.uploadUrl || !gen?.key) throw new Error("arena.ai did not return an upload URL")
      const putResp = await fetchImpl(gen.uploadUrl, {
        method: "PUT",
        headers: { "Content-Type": img.mimeType },
        body: img.bytes,
        signal,
      })
      if (!putResp.ok) throw new Error(`image upload failed (${putResp.status})`)
      entry = { key: gen.key, name: gen.key, contentType: img.mimeType, url: "", signedAt: 0 }
      if (attachmentCache.size >= MAX_ATTACHMENT_CACHE) {
        const oldest = attachmentCache.keys().next().value
        if (oldest !== undefined) attachmentCache.delete(oldest)
      }
      attachmentCache.set(hash, entry)
    }
    if (!entry.url || now - entry.signedAt > ATTACHMENT_SIGNED_URL_TTL_MS) {
      const signed = await postArenaApi(
        "/api/storage/get-signed-url",
        { key: entry.key },
        { authState, signal },
      )
      if (!signed?.url) throw new Error("arena.ai did not return a signed URL")
      entry.url = String(signed.url)
      entry.signedAt = now
    }
    return { name: entry.name, contentType: entry.contentType, url: entry.url }
  }

  async function prepareAttachments(imageRefs, { authState, model, signal }) {
    const attachments = []
    const notes = []
    if (!imageRefs || imageRefs.length === 0) return { attachments, notes }
    if (model && model.attachment === false) {
      notes.push(`[${imageRefs.length} image(s) omitted: ${model.id} does not accept image input]`)
      return { attachments, notes }
    }
    const seen = new Set()
    const unique = []
    for (const ref of imageRefs) {
      let approxBytes = 0
      if (ref.data) {
        approxBytes = Math.floor(String(ref.data).length * 3 / 4)
      } else if (typeof ref.url === "string" && ref.url.startsWith("data:")) {
        const comma = ref.url.indexOf(",")
        if (comma !== -1) approxBytes = Math.floor((ref.url.length - comma - 1) * 3 / 4)
      }
      if (approxBytes > MAX_ATTACHMENT_BYTES) {
        notes.push(
          `[Image omitted: image is about ${(approxBytes / (1024 * 1024)).toFixed(1)} MB (arena.ai limit is ${MAX_ATTACHMENT_BYTES / (1024 * 1024)} MB)]`,
        )
        continue
      }
      const source = ref.data ? `${ref.mimeType || ""}:${ref.data}` : String(ref.url || "")
      if (!source) continue
      const key = crypto.createHash("sha256").update(source).digest("hex")
      if (seen.has(key)) continue
      seen.add(key)
      unique.push(ref)
    }
    const kept = unique.slice(-MAX_ATTACHMENTS)
    if (unique.length > kept.length) {
      notes.push(
        `[${unique.length - kept.length} older image(s) omitted: arena.ai allows at most ${MAX_ATTACHMENTS} attachments per message]`,
      )
    }
    const mode = String(getTransportMode?.() || "auto").toLowerCase()
    const useChromium = mode !== "node" && (mode !== "auto" || Date.now() >= chromiumCooldownUntil)
    const chromium = useChromium ? getChromiumTransport?.() : null
    let totalBytes = 0
    for (const ref of kept) {
      try {
        let approxBytes = 0
        if (ref.data) {
          approxBytes = Math.floor(String(ref.data).length * 3 / 4)
        } else if (typeof ref.url === "string" && ref.url.startsWith("data:")) {
          const comma = ref.url.indexOf(",")
          if (comma !== -1) approxBytes = Math.floor((ref.url.length - comma - 1) * 3 / 4)
        }
        if (approxBytes > 0 && totalBytes + approxBytes > MAX_TOTAL_ATTACHMENT_BYTES) {
          throw new Error("total image size limit exceeded")
        }
        const img = await loadImageBytes(ref, { chromium, signal })
        if (!img.mimeType.startsWith("image/")) {
          throw new Error(`unsupported attachment type ${img.mimeType}`)
        }
        if (img.bytes.length > MAX_ATTACHMENT_BYTES) {
          throw new Error(
            `image is ${(img.bytes.length / (1024 * 1024)).toFixed(1)} MB (arena.ai limit is ${MAX_ATTACHMENT_BYTES / (1024 * 1024)} MB)`,
          )
        }
        if (totalBytes + img.bytes.length > MAX_TOTAL_ATTACHMENT_BYTES) {
          throw new Error("total image size limit exceeded")
        }
        totalBytes += img.bytes.length
        attachments.push(await uploadArenaImage(img, { authState, signal }))
      } catch (err) {
        notes.push(`[Image omitted: ${redactSecrets(err?.message || String(err || "upload failed"))}]`)
      }
    }
    return { attachments, notes }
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

    const toolChoiceNone =
      typeof toolChoice === "string" && toolChoice.trim().toLowerCase() === "none"
    const normalizedTools =
      Array.isArray(tools) && !toolChoiceNone ? normalizeTools(tools) : []
    const toolBridgeOn =
      Boolean(getToolBridgeEnabled?.()) && normalizedTools.length > 0 && !toolChoiceNone
    const toolSection = toolBridgeOn ? buildToolPromptSection(tools, toolChoice) : ""
    const nonSystemMessages = (messages || []).filter((m) => m && m.role !== "system" && m.role !== "developer")

    let authState
    try {
      authState = await resolveAuth({ forceRefresh: false, signal })
    } catch (err) {
      return {
        errorResponse: errorJsonResponse({
          status: 401,
          type: "authentication_error",
          message: err?.message || "Arena authentication failed.",
          protocol,
        }),
      }
    }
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

    const imageRefs = collectImageRefs(nonSystemMessages)
    const hasImages = imageRefs.length > 0
    const preparedAttachments = hasImages
      ? await prepareAttachments(imageRefs, { authState, model, signal })
      : { attachments: [], notes: [] }

    const accountKey = authState.accountId || crypto.createHash("sha256").update(authState.token).digest("hex").slice(0, 12)
    const sessionKey = makeSessionKey({ accountKey, modelId: model.id, messages: nonSystemMessages })
    const existingSession = sessions.get(sessionKey)
    const canReuseSession =
      Boolean(existingSession) &&
      nonSystemMessages.length > existingSession.messageCount &&
      !toolBridgeOn && // Re-send full context when tool definitions may change between turns
      !hasImages // Attachments belong to the current message; always resend the full context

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

      let prompt = useExisting
        ? buildFollowUpPrompt(nonSystemMessages)
        : buildFullPrompt({ systemText, messages: nonSystemMessages, toolSection })
      if (preparedAttachments.notes.length > 0) {
        const noteText = preparedAttachments.notes.join("\n")
        prompt = prompt ? `${prompt}\n\n${noteText}` : noteText
      }
      if (!prompt.trim() && preparedAttachments.attachments.length > 0) {
        prompt = "Analyze the attached image(s)."
      }
      if (toolBridgeOn && toolSection) {
        const reminder =
          'Tool reminder: the <client_tools> listed in the system instructions are available in this session. To call a tool, emit <client_tool_call>{"name":"...","arguments":{...}}</client_tool_call>.'
        prompt = prompt ? `${prompt}\n\n${reminder}` : reminder
      }

      const payload = {
        id: convId,
        ...(useExisting ? {} : { mode: "direct-battle" }),
        modelAId: model.upstreamId,
        userMessageId: uuid7(),
        modelAMessageId: uuid7(),
        userMessage: {
          content: prompt,
          experimental_attachments: preparedAttachments.attachments,
          metadata: {},
        },
        modality: model.modality || "chat",
      }
      return { url, payload, convId, useExisting }
    }

    let attempt = buildAttempt(false)
    let retriedAuth = false
    let retriedRecaptcha = false
    let retriedPageReload = false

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
        if (resp.status === 403 && !retriedRecaptcha && text.toLowerCase().includes("recaptcha")) {
          retriedRecaptcha = true
          attempt = buildAttempt(true)
          continue
        }
        if (isCloudflareChallenge(resp.status, ct, text)) {
          return {
            errorResponse: errorJsonResponse({
              status: 403,
              type: "authentication_error",
              message: "Cloudflare challenge blocked arena.ai request. Ensure Chromium transport is enabled.",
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
      let finishUsage = null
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
          } else if (evt.kind === "finish" && evt.usage) {
            finishUsage = evt.usage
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
            if (finishUsage && body?.stream_options?.include_usage) {
              const usageChunk = {
                id: completionId,
                object: "chat.completion.chunk",
                created,
                model: model.id,
                choices: [],
                usage: toOpenAIUsage(finishUsage),
              }
              controller.enqueue(encoder.encode(`data: ${JSON.stringify(usageChunk)}\n\n`))
            }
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
    let finishUsage = null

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
        else if (evt.kind === "finish" && evt.usage) finishUsage = evt.usage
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
        usage: toOpenAIUsage(finishUsage),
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
      let finishUsage = null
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
          } else if (evt.kind === "finish" && evt.usage) {
            finishUsage = evt.usage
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
              usage: finishUsage
                ? toAnthropicUsage(finishUsage)
                : { output_tokens: 0 },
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
    let finishUsage = null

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
        else if (evt.kind === "finish" && evt.usage) finishUsage = evt.usage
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
        usage: toAnthropicUsage(finishUsage),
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
