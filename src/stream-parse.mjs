/**
 * Parses Arena.ai's line-delimited evaluation stream format:
 *   ag: — reasoning / thinking delta
 *   a0: — answer text delta
 *   a2: / ak: — generated image or video
 *   ac: — citation source delta
 *   a3: — upstream error payload
 *   ad: — finish metadata ({ finishReason })
 */

export function normalizeStreamLine(raw) {
  let line = String(raw || "").trim()
  if (line.startsWith("data:")) {
    line = line.slice(5).trimStart()
  }
  return line
}

export function extractMediaMarkdown(line) {
  if (line.startsWith("a2:")) {
    try {
      const items = JSON.parse(line.slice(3))
      if (!Array.isArray(items) || !items[0] || typeof items[0] !== "object") return ""
      const obj = items[0]
      const mime = String(obj.mimeType || "")
      if (obj.type === "video" || mime.startsWith("video/")) {
        const url = obj.url || obj.image || ""
        return url ? `![Generated Video](${url})` : ""
      }
      if (obj.type === "image") {
        let url = obj.image || ""
        if (!url && typeof obj.data === "string" && obj.data) {
          url = `data:${mime || "image/png"};base64,${obj.data}`
        }
        return url ? `![Generated Image](${url})` : ""
      }
    } catch {
      return ""
    }
  }

  if (line.startsWith("ak:")) {
    try {
      const obj = JSON.parse(line.slice(3))
      if (!obj || typeof obj !== "object") return ""
      const mime = String(obj.mimeType || "")
      if (mime.startsWith("image") && typeof obj.data === "string" && obj.data) {
        return `![Generated Image](data:${mime || "image/png"};base64,${obj.data})`
      }
    } catch {
      return ""
    }
  }

  return ""
}

export function parseCitationSources(data) {
  try {
    const delta = JSON.parse(data)
    if (!delta || typeof delta !== "object" || delta.toolCallId !== "citation-source") return []
    if (typeof delta.argsTextDelta !== "string") return []
    const args = JSON.parse(delta.argsTextDelta)
    const src = args && typeof args === "object" ? args.source : null
    if (Array.isArray(src)) return src.filter((s) => s && typeof s === "object")
    if (src && typeof src === "object") return [src]
    return []
  } catch {
    return []
  }
}

function upstreamText(message) {
  const raw = String(message || "")
  try {
    const j = JSON.parse(raw)
    const inner = j?.message || j?.error
    if (typeof inner === "string" && inner) return inner
  } catch {
    // not JSON
  }
  return raw
}

/**
 * Rewrites arena.ai refusals that users mistake for plugin/API failures into a plain
 * bilingual explanation. `model` is the resolved catalog entry (may carry `premium`).
 */
export function explainArenaError(classified, model, { retryAfterSeconds = 0 } = {}) {
  if (!classified) return classified
  const detail = upstreamText(classified.message)
  const lower = detail.toLowerCase()
  const id = model?.id || "this model"
  if (lower.includes("not available for user selection")) {
    const message =
      model?.premium === true
        ? `arena.ai 拒绝了付费（Premium）模型 ${id}：当前账号没有使用该模型的权限。这不是插件或接口故障，请改用名称不带「Premium·付费」的免费模型。` +
          ` / arena.ai refused Premium model ${id}: this account has no access to it. This is not a plugin or API failure; pick a free model instead.`
        : `arena.ai 当前不允许这个账号选用模型 ${id}（可能是付费模型或暂时下线）。这不是插件或接口故障，请换一个模型。` +
          ` / arena.ai does not let this account select ${id} right now (premium or temporarily withdrawn). This is not a plugin or API failure; pick another model.`
    return { status: 400, type: "permission_error", message: `${message} [arena.ai: ${detail}]` }
  }
  if (lower.includes("invalid user message content")) {
    return {
      status: 400,
      type: "invalid_request_error",
      message:
        "arena.ai 拒绝了这个请求：单条消息内容过长或为空（arena.ai 限制每条消息最多 120000 个字符）。插件会自动裁剪超长上下文；若仍出现请检查是否发送了超大文本或附件。" +
        ` / arena.ai rejected the message content (a single message is capped at 120000 characters; the plugin trims oversized prompts automatically). [arena.ai: ${detail}]`,
    }
  }
  if (classified.status === 429) {
    const waitMinutes = Number(retryAfterSeconds) > 0 ? Math.max(1, Math.ceil(Number(retryAfterSeconds) / 60)) : 0
    const waitZh = waitMinutes > 0 ? `约 ${waitMinutes} 分钟` : "几分钟"
    const waitEn = waitMinutes > 0 ? `about ${waitMinutes} minute(s)` : "a few minutes"
    return {
      ...classified,
      message:
        `arena.ai 限流：请求太频繁或当前额度已用完，请等待${waitZh}再试。这不是插件或接口故障（图片上传和重试也会计入额度）。` +
        ` / arena.ai rate limit: too many requests or quota used up; wait ${waitEn} and retry. Image uploads and retries count toward the same quota. [arena.ai: ${detail}]`,
    }
  }
  return classified
}

export function classifyUpstreamError(errorValue) {
  const msg =
    typeof errorValue === "string"
      ? errorValue
      : errorValue && typeof errorValue === "object"
        ? String(errorValue.message || errorValue.error || JSON.stringify(errorValue))
        : String(errorValue || "Upstream Arena error")
  const lower = msg.toLowerCase()

  if (
    lower.includes("rate limit") ||
    lower.includes("too many requests") ||
    lower.includes("quota") ||
    lower.includes("429")
  ) {
    return { status: 429, type: "rate_limit_error", message: msg }
  }
  if (
    lower.includes("unauthorized") ||
    lower.includes("user not found") ||
    lower.includes("not authenticated") ||
    lower.includes("sign in") ||
    lower.includes("401")
  ) {
    return { status: 401, type: "authentication_error", message: msg }
  }
  if (lower.includes("recaptcha") || lower.includes("forbidden") || lower.includes("403")) {
    return { status: 403, type: "authentication_error", message: msg }
  }
  if (
    lower.includes("unavailable") ||
    lower.includes("overloaded") ||
    lower.includes("not available") ||
    lower.includes("offline")
  ) {
    return { status: 503, type: "service_unavailable", message: msg }
  }
  return { status: 502, type: "api_error", message: msg }
}

export function normalizeArenaUsage(raw) {
  if (!raw || typeof raw !== "object") return null
  const promptRaw = raw.promptTokens ?? raw.prompt_tokens ?? raw.input_tokens ?? raw.inputTokens
  const completionRaw =
    raw.completionTokens ?? raw.completion_tokens ?? raw.output_tokens ?? raw.outputTokens
  const promptTokens = Number(promptRaw)
  const completionTokens = Number(completionRaw)
  if (!Number.isFinite(promptTokens) && !Number.isFinite(completionTokens)) return null
  const prompt = Number.isFinite(promptTokens) ? promptTokens : 0
  const completion = Number.isFinite(completionTokens) ? completionTokens : 0
  const totalRaw = Number(raw.totalTokens ?? raw.total_tokens)
  return {
    promptTokens: prompt,
    completionTokens: completion,
    totalTokens: Number.isFinite(totalRaw) && totalRaw > 0 ? totalRaw : prompt + completion,
  }
}

export function parseArenaStreamLine(rawLine) {
  const line = normalizeStreamLine(rawLine)
  if (!line || line === "[DONE]") return []

  if (line.startsWith("ag:")) {
    try {
      const chunk = JSON.parse(line.slice(3))
      if (typeof chunk === "string" && chunk) return [{ kind: "reasoning", value: chunk }]
    } catch {
      return []
    }
    return []
  }

  if (line.startsWith("a0:")) {
    try {
      const chunk = JSON.parse(line.slice(3))
      if (typeof chunk === "string" && chunk) return [{ kind: "content", value: chunk }]
    } catch {
      return []
    }
    return []
  }

  if (line.startsWith("a2:") || line.startsWith("ak:")) {
    const md = extractMediaMarkdown(line)
    return md ? [{ kind: "content", value: md }] : []
  }

  if (line.startsWith("ac:")) {
    const sources = parseCitationSources(line.slice(3))
    return sources.length ? [{ kind: "citation", value: sources }] : []
  }

  if (line.startsWith("a3:")) {
    let err
    try {
      err = JSON.parse(line.slice(3))
    } catch {
      err = line.slice(3)
    }
    return [{ kind: "error", value: err }]
  }

  if (line.startsWith("ad:")) {
    try {
      const meta = JSON.parse(line.slice(3))
      const usage = normalizeArenaUsage(meta?.usage)
      return [{ kind: "finish", value: meta?.finishReason || "stop", ...(usage ? { usage } : {}) }]
    } catch {
      return [{ kind: "finish", value: "stop" }]
    }
  }

  // Fallback for plain OpenAI-style JSON chunks
  if (line.startsWith("{")) {
    try {
      const obj = JSON.parse(line)
      const choice = Array.isArray(obj?.choices) ? obj.choices[0] : null
      const delta = choice && typeof choice.delta === "object" ? choice.delta : null
      const events = []
      if (delta?.reasoning_content) {
        events.push({ kind: "reasoning", value: String(delta.reasoning_content) })
      }
      if (delta?.content) {
        events.push({ kind: "content", value: String(delta.content) })
      }
      if (choice?.finish_reason) {
        events.push({ kind: "finish", value: String(choice.finish_reason) })
      }
      return events
    } catch {
      return []
    }
  }

  return []
}

export async function* iterateStreamLines(readableStream) {
  if (!readableStream || typeof readableStream.getReader !== "function") return
  const reader = readableStream.getReader()
  const decoder = new TextDecoder("utf-8")
  let buffer = ""
  try {
    while (true) {
      const { done, value } = await reader.read()
      if (done) break
      buffer += decoder.decode(value, { stream: true })
      let nl
      while ((nl = buffer.indexOf("\n")) !== -1) {
        yield buffer.slice(0, nl)
        buffer = buffer.slice(nl + 1)
      }
    }
    buffer += decoder.decode()
    if (buffer) yield buffer
  } finally {
    try {
      reader.releaseLock()
    } catch {
      // ignore
    }
  }
}
