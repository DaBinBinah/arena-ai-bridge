import http from "node:http"
import https from "node:https"
import os from "node:os"
import path from "node:path"

export const ARENA_ORIGIN = "https://arena.ai"
export const ARENA_DIRECT_URL = "https://arena.ai/?mode=direct"
export const ARENA_AUTH_COOKIE = "arena-auth-prod-v1"
export const ARENA_AUTH_COOKIE_CHUNK_SIZE = 3180
export const RECAPTCHA_SITEKEY = "6LeTGMcsAAAAALuIlkVwIxaAuZA8VledA6d3Nnb0"
export const RECAPTCHA_ACTION = "chat_submit"

export const DEFAULT_USER_AGENT =
  "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36"

const ARENA_COOKIE_PAIR_RE = /(?:^|[;\s])(arena-auth-prod-v1(?:\.(\d+))?)\s*=\s*([^;\s]+)/g
// DevTools Application → Cookies table rows: "arena-auth-prod-v1.0<TAB>base64-..."
const ARENA_COOKIE_TABLE_RE = /(?:^|\r?\n)[ \t]*(arena-auth-prod-v1(?:\.(\d+))?)[ \t]+([^\s]+)/g
const EXTRA_COOKIE_NAMES = new Set(["cf_clearance", "__cf_bm", "_cfuvid", "provisional_user_id"])

export class ArenaAuthError extends Error {
  constructor(message, { status = 401, code = "arena_auth_error" } = {}) {
    super(redactSecrets(message))
    this.name = "ArenaAuthError"
    this.status = status
    this.code = code
  }
}

export function defaultStateDir() {
  const xdg = process.env.XDG_CONFIG_HOME
  const base = xdg || path.join(os.homedir(), ".config")
  return path.join(base, "arena-bridge")
}

export function redactSecrets(text) {
  let out = String(text || "")
  // Redact base64- session cookies, JWTs, and Bearer tokens
  out = out.replace(/base64-[A-Za-z0-9+/_=-]{16,}/g, "base64-[REDACTED]")
  out = out.replace(/eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g, "[REDACTED_JWT]")
  out = out.replace(/(arena-auth-prod-v1(?:\.\d+)?=)[^;\s"']+/g, "$1[REDACTED]")
  out = out.replace(/(Bearer\s+)[A-Za-z0-9._~+/-]{12,}/gi, "$1[REDACTED]")
  return out
}

/**
 * Formats an `arena-auth-prod-v1` value into cookie (name, value) pairs,
 * splitting long values (> 3180 bytes) into `.0`, `.1`, ... matching `@supabase/ssr`.
 */
export function formatArenaAuthCookiePairs(token) {
  const clean = String(token || "").trim()
  if (!clean) return []
  if (clean.length > ARENA_AUTH_COOKIE_CHUNK_SIZE) {
    const pairs = []
    for (let idx = 0, i = 0; i < clean.length; idx++, i += ARENA_AUTH_COOKIE_CHUNK_SIZE) {
      pairs.push([`${ARENA_AUTH_COOKIE}.${idx}`, clean.slice(i, i + ARENA_AUTH_COOKIE_CHUNK_SIZE)])
    }
    return pairs
  }
  return [[ARENA_AUTH_COOKIE, clean]]
}

export function buildArenaCookieHeader(token, extraCookies = {}) {
  const pairs = formatArenaAuthCookiePairs(token)
  const seen = new Set(pairs.map(([k]) => k))
  if (extraCookies && typeof extraCookies === "object") {
    for (const [k, v] of Object.entries(extraCookies)) {
      const name = String(k || "").trim()
      const val = String(v || "").trim()
      if (!name || !val || seen.has(name)) continue
      if (name === ARENA_AUTH_COOKIE || name.startsWith(`${ARENA_AUTH_COOKIE}.`)) continue
      pairs.push([name, val])
      seen.add(name)
    }
  }
  return pairs.map(([k, v]) => `${k}=${v}`).join("; ")
}

/**
 * Decodes `base64-<json>` (standard or URL-safe base64) used by Supabase SSR cookies.
 */
export function decodeArenaAuthSessionToken(token) {
  const raw = String(token || "").trim()
  if (!raw.startsWith("base64-")) return null
  let b64 = raw.slice("base64-".length)
  if (!b64) return null
  try {
    b64 = b64.replace(/-/g, "+").replace(/_/g, "/")
    const pad = (4 - (b64.length % 4)) % 4
    if (pad) b64 += "=".repeat(pad)
    const jsonText = Buffer.from(b64, "base64").toString("utf8")
    const parsed = JSON.parse(jsonText)
    return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? parsed : null
  } catch {
    return null
  }
}

export function encodeArenaAuthSessionToken(sessionObj) {
  const jsonText = JSON.stringify(sessionObj)
  const b64 = Buffer.from(jsonText, "utf8")
    .toString("base64")
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "")
  return `base64-${b64}`
}

export function isTruncatedArenaAuthToken(token) {
  const raw = String(token || "").trim()
  if (!raw.startsWith("base64-")) return false
  return decodeArenaAuthSessionToken(raw) === null
}

function decodeJwtPayload(jwt) {
  const text = String(jwt || "").trim()
  const parts = text.split(".")
  if (parts.length !== 3) return null
  try {
    let b64 = parts[1].replace(/-/g, "+").replace(/_/g, "/")
    const pad = (4 - (b64.length % 4)) % 4
    if (pad) b64 += "=".repeat(pad)
    const parsed = JSON.parse(Buffer.from(b64, "base64").toString("utf8"))
    return parsed && typeof parsed === "object" ? parsed : null
  } catch {
    return null
  }
}

export function extractAuthExpiryMs(token) {
  const session = decodeArenaAuthSessionToken(token)
  if (session) {
    if (typeof session.expires_at === "number" && session.expires_at > 0) {
      return session.expires_at > 1e12 ? session.expires_at : session.expires_at * 1000
    }
    if (typeof session.access_token === "string") {
      const jwt = decodeJwtPayload(session.access_token)
      if (jwt && typeof jwt.exp === "number" && jwt.exp > 0) return jwt.exp * 1000
    }
  }
  const directJwt = decodeJwtPayload(token)
  if (directJwt && typeof directJwt.exp === "number" && directJwt.exp > 0) {
    return directJwt.exp * 1000
  }
  return 0
}

export function extractAccountId(token) {
  const session = decodeArenaAuthSessionToken(token)
  if (session) {
    const email = session.user?.email
    if (typeof email === "string" && email.trim()) return email.trim()
    const uid = session.user?.id
    if (typeof uid === "string" && uid.trim()) return uid.trim()
    if (typeof session.access_token === "string") {
      const jwt = decodeJwtPayload(session.access_token)
      if (typeof jwt?.email === "string" && jwt.email.trim()) return jwt.email.trim()
      if (typeof jwt?.sub === "string" && jwt.sub.trim()) return jwt.sub.trim()
    }
  }
  return ""
}

export function combineSplitArenaCookies(cookieObjects) {
  if (!Array.isArray(cookieObjects)) return { token: "", extraCookies: {} }
  const chunks = new Map()
  let baseVal = ""
  const extraCookies = {}

  for (const item of cookieObjects) {
    if (!item || typeof item !== "object") continue
    const name = String(item.name || "").trim()
    const value = String(item.value || "").trim()
    if (!name || !value) continue
    if (name === ARENA_AUTH_COOKIE) {
      baseVal = value
    } else if (name.startsWith(`${ARENA_AUTH_COOKIE}.`)) {
      const idx = Number(name.slice(ARENA_AUTH_COOKIE.length + 1))
      if (Number.isInteger(idx) && idx >= 0) chunks.set(idx, value)
    } else if (EXTRA_COOKIE_NAMES.has(name)) {
      extraCookies[name] = value
    }
  }

  let token = ""
  if (chunks.size > 0) {
    token = [...chunks.keys()]
      .sort((a, b) => a - b)
      .map((i) => chunks.get(i))
      .join("")
  } else if (baseVal) {
    token = baseVal
  }
  return { token, extraCookies }
}

/**
 * Normalizes any user-pasted Arena auth credential into `{ token, email, password, extraCookies }`.
 * Accepts:
 * - Combined `base64-...` value
 * - Raw `Cookie` header containing `arena-auth-prod-v1.0=...; arena-auth-prod-v1.1=...`
 * - Cookie-Editor JSON array `[{"name":"arena-auth-prod-v1.0","value":"..."}, ...]`
 * - JSON object `{ token?, cookie?, email?, password?, extraCookies? }`
 * - Multi-line / whitespace-separated `.0` + `.1` chunks
 */
export function normalizeArenaAuthInput(raw) {
  const text = String(raw || "").trim()
  if (!text) return { token: "", email: "", password: "", extraCookies: {} }

  // 1) JSON array (Cookie-Editor export)
  if (text.startsWith("[") && text.endsWith("]")) {
    try {
      const arr = JSON.parse(text)
      if (Array.isArray(arr)) {
        const { token, extraCookies } = combineSplitArenaCookies(arr)
        if (token) return { token, email: "", password: "", extraCookies }
      }
    } catch {
      // fall through
    }
  }

  // 2) JSON object ({ token, email, password, ... })
  if (text.startsWith("{") && text.endsWith("}")) {
    try {
      const obj = JSON.parse(text)
      if (obj && typeof obj === "object" && !Array.isArray(obj)) {
        const nested = obj.token || obj.cookie || obj.authToken || obj.auth_token || ""
        const parsedNested = nested ? normalizeArenaAuthInput(nested) : { token: "", extraCookies: {} }
        return {
          token: parsedNested.token,
          email: String(obj.email || "").trim(),
          password: String(obj.password || "").trim(),
          extraCookies: {
            ...(parsedNested.extraCookies || {}),
            ...(obj.extraCookies && typeof obj.extraCookies === "object" ? obj.extraCookies : {}),
          },
        }
      }
    } catch {
      // fall through
    }
  }

  // 3) Cookie header or key=value pairs (also accept "name = value" spacing)
  const collectPairs = (re) => {
    re.lastIndex = 0
    const found = new Map()
    let base = ""
    let any = false
    let hit
    while ((hit = re.exec(text)) !== null) {
      any = true
      const name = hit[1]
      const idxStr = hit[2]
      const val = String(hit[3] || "")
        .trim()
        .replace(/^["']|["']$/g, "")
      if (!val) continue
      if (idxStr !== undefined && /^\d+$/.test(idxStr)) {
        found.set(Number(idxStr), val)
      } else if (name === ARENA_AUTH_COOKIE && !base) {
        base = val
      }
    }
    return { any, chunks: found, baseVal: base }
  }

  let parsed = collectPairs(ARENA_COOKIE_PAIR_RE)
  // DevTools "Application → Cookies" table copy (tab/space separated, no '=')
  if (!parsed.any) parsed = collectPairs(ARENA_COOKIE_TABLE_RE)
  const { chunks, baseVal } = parsed
  if (parsed.any) {
    const extraCookies = {}
    for (const extraName of EXTRA_COOKIE_NAMES) {
      const re = new RegExp(`(?:^|[;\\s])${extraName}\\s*=\\s*([^;\\s]+)`)
      const em = re.exec(text)
      if (em && em[1]) extraCookies[extraName] = em[1].trim()
    }
    const token =
      chunks.size > 0
        ? [...chunks.keys()]
            .sort((a, b) => a - b)
            .map((i) => chunks.get(i))
            .join("")
        : baseVal
    return { token, email: "", password: "", extraCookies }
  }

  // 4) Whitespace-separated .0 + .1 chunks pasted across lines
  if (/\s/.test(text)) {
    const joined = text.replace(/\s+/g, "")
    if (joined.startsWith("base64-") && decodeArenaAuthSessionToken(joined)) {
      return { token: joined, email: "", password: "", extraCookies: {} }
    }
  }

  return { token: text, email: "", password: "", extraCookies: {} }
}

export function isCloudflareChallenge(status, contentType, bodyPreview = "") {
  if (Number(status) !== 403 && Number(status) !== 503) return false
  const ct = String(contentType || "").toLowerCase()
  const preview = String(bodyPreview || "").toLowerCase()
  if (ct.includes("text/html") && (preview.includes("just a moment") || preview.includes("cf-error") || preview.includes("attention required") || preview.includes("cloudflare"))) {
    return true
  }
  return false
}

export function hasProxyEnv(env = process.env) {
  return Boolean(
    env.HTTP_PROXY ||
      env.HTTPS_PROXY ||
      env.ALL_PROXY ||
      env.http_proxy ||
      env.https_proxy ||
      env.all_proxy,
  )
}

/**
 * Zero-dependency node:http / node:https streaming fallback returning a standard
 * Web Response(ReadableStream) to bypass Bun fetch() Cloudflare TLS 403s.
 */
export function fetchViaNodeHttp(url, init = {}) {
  return new Promise((resolve, reject) => {
    const parsed = new URL(url)
    const isHttps = parsed.protocol === "https:"
    const mod = isHttps ? https : http
    const headersObj = {}
    if (init.headers) {
      const entries =
        typeof init.headers.entries === "function"
          ? [...init.headers.entries()]
          : Object.entries(init.headers)
      for (const [k, v] of entries) {
        if (v !== undefined && v !== null) headersObj[k] = String(v)
      }
    }

    const req = mod.request(
      parsed,
      {
        method: init.method || "GET",
        headers: headersObj,
      },
      (res) => {
        const resHeaders = new Headers()
        for (const [k, v] of Object.entries(res.headers)) {
          if (Array.isArray(v)) {
            for (const item of v) resHeaders.append(k, item)
          } else if (v !== undefined) {
            resHeaders.set(k, String(v))
          }
        }
        const stream = new ReadableStream({
          start(controller) {
            res.on("data", (chunk) => controller.enqueue(new Uint8Array(chunk)))
            res.on("end", () => controller.close())
            res.on("error", (err) => controller.error(err))
          },
          cancel() {
            res.destroy()
          },
        })
        resolve(
          new Response(stream, {
            status: res.statusCode || 500,
            statusText: res.statusMessage || "",
            headers: resHeaders,
          }),
        )
      },
    )

    const onAbort = () => {
      req.destroy(init.signal?.reason || new Error("Aborted"))
    }
    if (init.signal) {
      if (init.signal.aborted) {
        onAbort()
        return
      }
      init.signal.addEventListener("abort", onAbort, { once: true })
    }

    req.on("error", (err) => {
      init.signal?.removeEventListener?.("abort", onAbort)
      reject(err)
    })
    req.on("close", () => {
      init.signal?.removeEventListener?.("abort", onAbort)
    })

    if (init.body !== undefined && init.body !== null) {
      if (typeof init.body === "string" || Buffer.isBuffer(init.body) || init.body instanceof Uint8Array) {
        req.write(init.body)
      } else {
        req.write(String(init.body))
      }
    }
    req.end()
  })
}

export function extractSetCookies(headers) {
  if (!headers) return []
  if (typeof headers.getSetCookie === "function") {
    return headers.getSetCookie()
  }
  const raw = typeof headers.get === "function" ? headers.get("set-cookie") : headers["set-cookie"]
  if (!raw) return []
  if (Array.isArray(raw)) return raw
  // Split combined Set-Cookie header safely (skipping commas inside Expires=Wed, ...)
  return String(raw).split(/,(?=\s*[!#$%&'*+\-.^_`|~0-9A-Za-z]+=)/)
}

export function parseSetCookieHeaders(setCookieLines) {
  const objects = []
  for (const line of setCookieLines || []) {
    const firstPart = String(line || "").split(";")[0] || ""
    const eq = firstPart.indexOf("=")
    if (eq <= 0) continue
    const name = firstPart.slice(0, eq).trim()
    const value = firstPart.slice(eq + 1).trim()
    if (name && value) objects.push({ name, value })
  }
  return combineSplitArenaCookies(objects)
}

export function createArenaAuthClient({
  fetchImpl = globalThis.fetch,
  origin = ARENA_ORIGIN,
  userAgent = DEFAULT_USER_AGENT,
} = {}) {
  const baseOrigin = String(origin || ARENA_ORIGIN).replace(/\/+$/, "")

  async function doFetch(url, init) {
    const resp = await fetchImpl(url, init)
    if (
      fetchImpl === globalThis.fetch &&
      !hasProxyEnv() &&
      resp.status === 403 &&
      String(resp.headers.get("content-type") || "").toLowerCase().includes("text/html")
    ) {
      const preview = await resp.text().catch(() => "")
      if (isCloudflareChallenge(resp.status, resp.headers.get("content-type"), preview)) {
        return fetchViaNodeHttp(url, init)
      }
      return new Response(preview, { status: resp.status, headers: resp.headers })
    }
    return resp
  }

  async function signInWithEmail({ email, password, extraCookies = {}, signal } = {}) {
    const cleanEmail = String(email || "").trim()
    const cleanPassword = String(password || "").trim()
    if (!cleanEmail || !cleanPassword) {
      throw new ArenaAuthError("Email and password are required for Arena sign-in.", {
        status: 400,
        code: "missing_credentials",
      })
    }

    const cookieHeader = buildArenaCookieHeader("", extraCookies)
    const headers = {
      Accept: "*/*",
      "Content-Type": "application/json",
      Origin: baseOrigin,
      Referer: `${baseOrigin}/`,
      "User-Agent": userAgent,
    }
    if (cookieHeader) headers.Cookie = cookieHeader

    const resp = await doFetch(`${baseOrigin}/nextjs-api/sign-in/email`, {
      method: "POST",
      headers,
      body: JSON.stringify({
        email: cleanEmail,
        password: cleanPassword,
        shouldLinkHistory: true,
      }),
      signal,
    })

    const contentType = resp.headers.get("content-type") || ""
    const rawText = await resp.text().catch(() => "")
    if (isCloudflareChallenge(resp.status, contentType, rawText)) {
      throw new ArenaAuthError(
        "Cloudflare blocked direct email sign-in. Use Browser Login or enable Chromium transport.",
        { status: 403, code: "cloudflare_challenge" },
      )
    }

    let data = null
    try {
      data = JSON.parse(rawText)
    } catch {
      data = null
    }

    if (!resp.ok || !data || data.success === false) {
      const reason =
        data?.requiresVerification
          ? "Arena account requires email verification before sign-in."
          : data?.error || data?.message || `Arena sign-in failed (HTTP ${resp.status})`
      throw new ArenaAuthError(reason, { status: resp.status || 401, code: "sign_in_failed" })
    }

    const parsedCookies = parseSetCookieHeaders(extractSetCookies(resp.headers))
    let token = parsedCookies.token
    if (!token && data.session && typeof data.session === "object" && data.session.access_token) {
      token = encodeArenaAuthSessionToken(data.session)
    }
    if (!token) {
      throw new ArenaAuthError("Arena sign-in succeeded but no arena-auth-prod-v1 cookie was returned.", {
        status: 401,
        code: "missing_session_cookie",
      })
    }

    const expiresAt = extractAuthExpiryMs(token) || Date.now() + 55 * 60 * 1000
    const accountId = extractAccountId(token) || cleanEmail
    return {
      token,
      expiresAt,
      accountId,
      extraCookies: { ...extraCookies, ...parsedCookies.extraCookies },
    }
  }

  async function refreshSession({ token, email, password, extraCookies = {}, supabaseAnonKey = "", signal } = {}) {
    // 1) Prefer email/password re-sign-in when available
    if (email && password) {
      return signInWithEmail({ email, password, extraCookies, signal })
    }

    // 2) Try Supabase refresh_token exchange if session has refresh_token + issuer URL + anon key
    const session = decodeArenaAuthSessionToken(token)
    const refreshToken = String(session?.refresh_token || "").trim()
    const jwt = session?.access_token ? decodeJwtPayload(session.access_token) : null
    const iss = typeof jwt?.iss === "string" ? jwt.iss.replace(/\/+$/, "") : ""
    const anonKey = String(supabaseAnonKey || "").trim()

    if (refreshToken && iss && anonKey) {
      const resp = await doFetch(`${iss}/token?grant_type=refresh_token`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          apikey: anonKey,
          Authorization: `Bearer ${anonKey}`,
          Origin: baseOrigin,
          Referer: `${baseOrigin}/`,
          "User-Agent": userAgent,
        },
        body: JSON.stringify({ refresh_token: refreshToken }),
        signal,
      })
      if (resp.ok) {
        const refreshed = await resp.json().catch(() => null)
        if (refreshed && typeof refreshed.access_token === "string" && refreshed.access_token) {
          const merged = {
            ...session,
            ...refreshed,
            refresh_token: refreshed.refresh_token || refreshToken,
          }
          const newToken = encodeArenaAuthSessionToken(merged)
          return {
            token: newToken,
            expiresAt: extractAuthExpiryMs(newToken) || Date.now() + 55 * 60 * 1000,
            accountId: extractAccountId(newToken),
            extraCookies,
          }
        }
      }
    }

    return null
  }

  /**
   * Renews a cookie session the way the browser does: arena.ai's Next.js server refreshes
   * the Supabase session itself and returns fresh `arena-auth-prod-v1.0/.1` chunks in
   * Set-Cookie on an authenticated request (e.g. GET /api/me). No Supabase anon key needed.
   */
  async function refreshViaArenaServer({ token, extraCookies = {}, signal } = {}) {
    const cleanToken = String(token || "").trim()
    if (!cleanToken) return null
    const cookieHeader = buildArenaCookieHeader(cleanToken, extraCookies || {})
    const resp = await doFetch(`${baseOrigin}/api/me`, {
      method: "GET",
      headers: {
        Accept: "application/json, text/plain, */*",
        Cookie: cookieHeader,
        Origin: baseOrigin,
        Referer: `${baseOrigin}/`,
        "User-Agent": userAgent,
      },
      signal,
    })
    if (!resp.ok) return null
    const refreshed = parseSetCookieHeaders(extractSetCookies(resp.headers))
    if (!refreshed.token || refreshed.token === cleanToken) return null
    return {
      token: refreshed.token,
      expiresAt: extractAuthExpiryMs(refreshed.token) || Date.now() + 55 * 60 * 1000,
      accountId: extractAccountId(refreshed.token),
      extraCookies: { ...(extraCookies || {}), ...(refreshed.extraCookies || {}) },
    }
  }

  return {
    signInWithEmail,
    refreshSession,
    refreshViaArenaServer,
  }
}
