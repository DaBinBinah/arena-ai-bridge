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
  // An HTML page (Cloudflare interstitial, proxy error page) is noise in an error message:
  // keep only its title.
  if (/<!doctype html|<html[\s>]/i.test(raw)) {
    const title = raw.match(/<title[^>]*>([^<]*)<\/title>/i)?.[1]?.trim()
    return title ? `HTML page "${title}"` : "HTML page"
  }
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
export function explainArenaError(classified, model) {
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
  if (lower.includes("user not found")) {
    return {
      status: 401,
      type: "authentication_error",
      message:
        "Arena 登录已失效：arena.ai 已作废这个账号的登录会话。请在 Magpie 的 Arena Bridge 里重新登录该账号（建议先更新插件到最新版）。这不是插件或接口故障。" +
        ` / Arena sign-in expired: arena.ai revoked this account's session. Sign in to this account again in Arena Bridge. [arena.ai: ${detail}]`,
    }
  }
  if (lower.includes("recaptcha")) {
    return {
      status: 403,
      type: "permission_error",
      message:
        "arena.ai 的人机验证没通过：arena.ai 用的是无感的 reCAPTCHA v3，不会弹出验证框，也和登录无关，它只在后台给这台电脑/网络/账号打分，分数低就拒绝（插件已自动换新验证令牌重试过一次）。" +
        "这不是插件或接口故障，常见原因是短时间内请求太多、或使用了代理 / 机场 / 数据中心 IP。请先停用几十分钟到几个小时，降低请求频率，或换个网络 / 关闭代理后再试；期间可以在普通浏览器里打开 arena.ai 正常聊几句。" +
        ` / arena.ai's reCAPTCHA check failed. arena.ai uses invisible reCAPTCHA v3: no challenge is ever shown and this is unrelated to sign-in; it silently scores the device, network and account and rejects low scores (the plugin already retried once with a fresh token). This is not a plugin or API failure; it usually follows heavy use or a proxy / VPN / datacenter IP. Pause for a while (minutes to hours), send fewer requests, or switch networks, then retry. [arena.ai: ${detail}]`,
    }
  }
  if (classified.status === 429 && lower.includes("daily spend limit")) {
    return {
      ...classified,
      message:
        "arena.ai 今日额度已用完：这个 arena.ai 账号今天的免费使用额度花光了（按天计算，不是请求太快），等几分钟没用，要等 arena.ai 重置额度后才能继续用；急用可以在 Arena Bridge 里换另一个 arena.ai 账号。这不是插件或接口故障。" +
        ` / arena.ai daily limit reached: this arena.ai account has used up today's allowance (a daily cap, not a burst limit). Waiting a few minutes won't help; retry after arena.ai resets it, or switch to another arena.ai account in Arena Bridge. [arena.ai: ${detail}]`,
    }
  }
  if (classified.status === 429) {
    return {
      ...classified,
      message:
        "arena.ai 限流：请求太频繁或当前额度已用完，请稍等几分钟再试。这不是插件或接口故障。" +
        ` / arena.ai rate limit: too many requests or quota used up; wait a few minutes and retry. [arena.ai: ${detail}]`,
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
      return [{ kind: "finish", value: meta?.finishReason || "stop" }]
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

/**
 * arena.ai sits behind Cloudflare. When Cloudflare (not arena.ai) answers with its
 * "Just a moment..." challenge, say so plainly: users read it as a quota or plugin failure.
 */
export function explainCloudflareBlock({ status, viaChromium }) {
  const code = Number(status) === 429 ? 429 : 403
  const zh = viaChromium
    ? "arena.ai 前面的 Cloudflare 防护拦截了这次请求（「Just a moment...」人机验证），插件已自动在后台浏览器里重新验证并重试，仍未通过。这不是 Arena 额度用完，也不是插件或接口故障，通常是当前网络的 IP 请求太频繁或被 Cloudflare 标记（代理、机场、数据中心 IP 常见）。请等几分钟再试，或换个网络 / 关闭代理后重试。"
    : "arena.ai 前面的 Cloudflare 防护拦截了这次请求（「Just a moment...」人机验证）。当前没有使用插件内置的后台 Chromium 传输层（本机未找到 Chrome / Edge / Brave，或传输层被关闭），直连请求过不了 Cloudflare。请安装 Google Chrome 后重启 Magpie，再重试。"
  const en = viaChromium
    ? "Cloudflare in front of arena.ai blocked this request with its challenge; the plugin re-ran the check in its background browser and retried, without success. This is not an Arena quota or plugin failure: the network's IP is usually rate-limited or flagged (proxies, VPNs, datacenter IPs). Wait a few minutes, or retry from another network / without the proxy."
    : "Cloudflare in front of arena.ai blocked this request with its challenge, and the plugin's background Chromium transport is not in use (no Chrome / Edge / Brave found, or it is turned off). Install Google Chrome, restart Magpie and retry."
  return {
    status: code,
    type: code === 429 ? "rate_limit_error" : "permission_error",
    message: `${zh} / ${en}`,
  }
}
