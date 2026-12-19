import {
  ARENA_AUTH_COOKIE,
  ARENA_DIRECT_URL,
  ARENA_ORIGIN,
  combineSplitArenaCookies,
  createArenaAuthClient,
  decodeArenaAuthSessionToken,
  extractAccountId,
  extractAuthExpiryMs,
  isTruncatedArenaAuthToken,
  normalizeArenaAuthInput,
  redactSecrets,
} from "./arena-auth.mjs"
import { createArenaClient } from "./arena-client.mjs"
import { createModelCatalog, toMagpieModelsMap } from "./arena-models.mjs"
import {
  ArenaChromiumTransport,
  chromiumAvailable,
  defaultChromiumProfileDir,
  defaultHeadlessProfileDir,
  getSharedChromiumTransport,
  interactiveBrowserLogin,
} from "./chromium-fetch.mjs"

export const PROVIDER_ID = "arena"
const REFRESH_LEAD_MS = 5 * 60 * 1000
const EXPIRY_SKEW_MS = 30_000

// reCAPTCHA v3 scores the browser profile at mint time. The dedicated isolated profile is
// pristine (no browsing history / Google session) and arena.ai scores its tokens ~0, which
// surfaces as "403 recaptcha validation failed". Default the background transport to the
// trusted login profile so it mints tokens like the real browser. Set
// ARENA_BACKGROUND_PROFILE=isolated (or the plugin option) to keep the old behaviour.
export function resolveBackgroundProfile(raw) {
  const v = String(raw ?? "").trim().toLowerCase()
  if (v === "isolated" || v === "fresh" || v === "clean") return defaultHeadlessProfileDir()
  return defaultChromiumProfileDir()
}

export function resolveTransportMode(raw) {
  if (raw === true) return "chromium"
  if (raw === false || raw === undefined || raw === null) return "auto"
  const text = String(raw).trim().toLowerCase()
  if (!text || text === "false" || text === "auto") return "auto"
  if (text === "true" || text === "chromium" || text === "browser" || text === "chrome") return "chromium"
  if (text === "node" || text === "native" || text === "direct") return "node"
  return "auto"
}

function parseRefreshBundle(rawRefresh) {
  const text = String(rawRefresh || "").trim()
  if (!text) return {}
  if (text.startsWith("{") && text.endsWith("}")) {
    try {
      const parsed = JSON.parse(text)
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) return parsed
    } catch {
      // ignore
    }
  }
  return { refreshToken: text }
}

function extractCredentialFromAuth(auth) {
  if (!auth || typeof auth !== "object") return null

  if (auth.type === "oauth") {
    const token = String(auth.access || "").trim()
    const bundle = parseRefreshBundle(auth.refresh)
    const expiresAt = Number(auth.expires) || extractAuthExpiryMs(token) || 0
    return {
      authType: "oauth",
      token,
      email: String(bundle.email || "").trim(),
      password: String(bundle.password || "").trim(),
      extraCookies: bundle.extraCookies && typeof bundle.extraCookies === "object" ? bundle.extraCookies : {},
      expiresAt,
      accountId: String(auth.accountId || extractAccountId(token) || bundle.email || "").trim(),
      rawRefresh: auth.refresh || "",
    }
  }

  if (auth.type === "api") {
    const normalized = normalizeArenaAuthInput(auth.key)
    const expiresAt = extractAuthExpiryMs(normalized.token) || 0
    return {
      authType: "api",
      token: normalized.token,
      email: normalized.email,
      password: normalized.password,
      extraCookies: normalized.extraCookies || {},
      expiresAt,
      accountId: extractAccountId(normalized.token) || normalized.email || "",
      rawRefresh: "",
    }
  }

  return null
}

export function createArenaProviderHooks(input = {}, options = {}) {
  const origin = String(options.origin || process.env.ARENA_ORIGIN || ARENA_ORIGIN).replace(/\/+$/, "")
  const fetchImpl = options.fetchImpl || globalThis.fetch
  const browserLoginImpl = options.interactiveBrowserLogin || interactiveBrowserLogin
  const getChromium =
    options.getChromiumTransport ||
    (() =>
      chromiumAvailable()
        ? getSharedChromiumTransport({
            origin,
            // reCAPTCHA v3 scores the browser profile that mints the token. The isolated
            // profile is brand new and scores ~0, so arena.ai rejects its tokens with 403
            // recaptcha validation failed. The login profile has the user's real browsing
            // history / Google session and mints tokens the same way the browser does.
            profileDir: backgroundProfileDir(),
          })
        : null)

  const authClient = options.authClient || createArenaAuthClient({ fetchImpl, origin })
  const modelCatalog = options.modelCatalog || createModelCatalog({ fetchImpl, origin })

  const readOption = (key, fallback) => {
    const fromMagpie = input?.magpie?.option?.(PROVIDER_ID, key)
    if (fromMagpie !== undefined) return fromMagpie
    if (options && options[key] !== undefined) return options[key]
    return fallback
  }

  const backgroundProfileDir = () =>
    resolveBackgroundProfile(
      process.env.ARENA_BACKGROUND_PROFILE ?? readOption("background_profile", "trusted"),
    )

  const getTransportMode = () => {
    const envOverride = process.env.ARENA_TRANSPORT
    if (envOverride) return resolveTransportMode(envOverride)
    return resolveTransportMode(readOption("chromium_transport", false))
  }

  // Supabase anon key for refreshing cookie-only sessions via refresh_token.
  // Optional: without it an expired cookie session reports a clear error instead of
  // silently sending an expired access token.
  const getSupabaseAnonKey = () => {
    const env = String(process.env.ARENA_SUPABASE_ANON_KEY || "").trim()
    if (env) return env
    const fromOption = String(readOption("supabase_anon_key", "") || "").trim()
    if (fromOption) return fromOption
    return String(options?.supabaseAnonKey || "").trim()
  }

  const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms))

  const getBrowserReloginEnabled = () => {
    const env = String(process.env.ARENA_BROWSER_REFRESH || "").trim().toLowerCase()
    if (env === "1" || env === "true") return true
    if (env === "0" || env === "false") return false
    return readOption("browser_relogin", false) === true
  }

  /**
   * Silent re-login using the dedicated browser-login profile: if a Google/other provider
   * session is still alive there, loading arena.ai signs the user back in and writes a fresh
   * arena-auth-prod-v1 cookie — exactly what the browser does. Best-effort and bounded.
   */
  async function refreshViaBrowserProfile({ signal } = {}) {
    if (!getBrowserReloginEnabled() || origin !== ARENA_ORIGIN) return null
    let transport = null
    try {
      transport = new ArenaChromiumTransport({ profileDir: defaultChromiumProfileDir(), headless: true })
      await transport.fetch(ARENA_DIRECT_URL, { method: "GET", signal })
      const cdp = await transport.ensureStarted({ signal })
      const deadline = Date.now() + 15000
      while (Date.now() < deadline) {
        if (signal?.aborted) return null
        const { cookies } = await cdp
          .send("Network.getCookies", { urls: [origin] })
          .catch(() => ({ cookies: [] }))
        const authCookies = (cookies || []).filter(
          (c) => c.name === ARENA_AUTH_COOKIE || c.name.startsWith(`${ARENA_AUTH_COOKIE}.`),
        )
        if (authCookies.length) {
          const { token, extraCookies } = combineSplitArenaCookies(authCookies)
          if (token && !isTruncatedArenaAuthToken(token)) {
            return {
              token,
              expiresAt: extractAuthExpiryMs(token) || Date.now() + 55 * 60 * 1000,
              accountId: extractAccountId(token),
              extraCookies,
            }
          }
        }
        await sleep(500)
      }
    } catch {
      return null
    } finally {
      transport?.close()
    }
    return null
  }

  const getToolBridgeEnabled = () => readOption("tool_bridge", true) !== false
  const getBattleFreeEnabled = () => readOption("battle_free", true) !== false
  const getHidePremium = () => readOption("hide_premium", false) === true

  const arenaClient = createArenaClient({
    origin,
    fetchImpl,
    modelCatalog,
    getChromiumTransport: getChromium,
    getTransportMode,
    getToolBridgeEnabled,
    getBattleFreeEnabled,
    providerId: PROVIDER_ID,
  })

  // Single-flight refresh lock keyed by credential identity so concurrent 401s share one refresh
  const inflightRefresh = new Map()
  // In-memory rotated token cache keyed by initial credential string (isolated per account)
  const memRotated = new Map()

  async function persistRefreshedAuth(cred, refreshed) {
    const setter = input?.client?.auth?.set
    if (typeof setter !== "function") return
    try {
      if (cred.authType === "oauth") {
        const nextRefresh =
          cred.email && cred.password
            ? JSON.stringify({
                email: cred.email,
                password: cred.password,
                extraCookies: refreshed.extraCookies || cred.extraCookies || {},
              })
            : cred.rawRefresh || refreshed.token
        await setter({
          path: { id: PROVIDER_ID },
          body: {
            type: "oauth",
            access: refreshed.token,
            refresh: nextRefresh,
            expires: refreshed.expiresAt,
            ...(refreshed.accountId ? { accountId: refreshed.accountId } : {}),
          },
        })
      } else if (cred.authType === "api") {
        await setter({
          path: { id: PROVIDER_ID },
          body: {
            type: "api",
            key: JSON.stringify({
              token: refreshed.token,
              ...(cred.email ? { email: cred.email } : {}),
              ...(cred.password ? { password: cred.password } : {}),
              extraCookies: refreshed.extraCookies || cred.extraCookies || {},
            }),
            expires: refreshed.expiresAt,
          },
        })
      }
    } catch {
      // Never break an already-refreshed in-memory request if host persistence fails
    }
  }

  async function refreshCredential(cred, { signal } = {}) {
    if (!cred) return null
    const lockKey = `${cred.authType}:${cred.accountId || cred.email || cred.token.slice(0, 24)}`
    if (inflightRefresh.has(lockKey)) {
      return inflightRefresh.get(lockKey)
    }

    const task = (async () => {
      let refreshed = null
      const anonKey = getSupabaseAnonKey()
      const session = decodeArenaAuthSessionToken(cred.token)

      // Browser-equivalent path: exchange the refresh_token directly with Supabase.
      // Unlike arena.ai's server-side Set-Cookie rotation, this still works after the
      // access_token has expired, as long as the refresh_token itself is valid.
      if (anonKey && session?.refresh_token) {
        refreshed = await authClient
          .refreshSession({
            token: cred.token,
            email: cred.email,
            password: cred.password,
            extraCookies: cred.extraCookies,
            supabaseAnonKey: anonKey,
            signal,
          })
          .catch(() => null)
      }

      // Fallback: arena.ai's Next.js server rotates the cookie when the access_token is
      // still valid and returns fresh arena-auth-prod-v1 chunks in Set-Cookie.
      if (!refreshed?.token && cred.authType === "api" && !(cred.email && cred.password)) {
        refreshed = await authClient
          .refreshViaArenaServer({
            token: cred.token,
            extraCookies: cred.extraCookies,
            signal,
          })
          .catch(() => null)
      }
      if (!refreshed?.token) {
        refreshed = await authClient.refreshSession({
          token: cred.token,
          email: cred.email,
          password: cred.password,
          extraCookies: cred.extraCookies,
          supabaseAnonKey: anonKey,
          signal,
        })
      }
      // Last resort: silently re-open arena.ai in the dedicated browser-login profile.
      // If a Google/provider session is still alive there, this yields a fresh cookie.
      if (!refreshed?.token && cred.authType === "api") {
        refreshed = await refreshViaBrowserProfile({ signal })
      }
      if (!refreshed?.token) return null
      memRotated.set(lockKey, refreshed)
      await persistRefreshedAuth(cred, refreshed)
      return refreshed
    })().finally(() => {
      inflightRefresh.delete(lockKey)
    })

    inflightRefresh.set(lockKey, task)
    return task
  }

  const refreshTimers = new Map()

  function authFromRefreshedCredential(cred, refreshed) {
    if (cred.authType === "oauth") {
      return {
        type: "oauth",
        access: refreshed.token,
        refresh: cred.rawRefresh || refreshed.token,
        expires: refreshed.expiresAt,
        ...(refreshed.accountId ? { accountId: refreshed.accountId } : {}),
      }
    }
    return {
      type: "api",
      key: JSON.stringify({
        token: refreshed.token,
        ...(cred.email ? { email: cred.email } : {}),
        ...(cred.password ? { password: cred.password } : {}),
        extraCookies: refreshed.extraCookies || cred.extraCookies || {},
      }),
      expires: refreshed.expiresAt,
    }
  }

  function scheduleProactiveRefresh(auth) {
    const cred = extractCredentialFromAuth(auth)
    if (!cred) return
    const expiresAt = Number(cred.expiresAt) || 0
    if (!expiresAt || expiresAt <= Date.now()) return
    const lockKey = `${cred.authType}:${cred.accountId || cred.email || cred.token.slice(0, 24)}`
    const previous = refreshTimers.get(lockKey)
    if (previous && previous.expiresAt === expiresAt) return
    if (previous) {
      clearTimeout(previous.timer)
      refreshTimers.delete(lockKey)
    }
    const delayMs = Math.min(Math.max(0, expiresAt - REFRESH_LEAD_MS - Date.now()), 2_147_483_647)
    const timer = setTimeout(async () => {
      refreshTimers.delete(lockKey)
      try {
        const refreshed = await refreshCredential(cred, {})
        if (refreshed?.token) {
          scheduleProactiveRefresh(authFromRefreshedCredential(cred, refreshed))
        }
      } catch {
        // Best-effort; the next request still surfaces a clear auth error.
      }
    }, delayMs)
    timer.unref?.()
    refreshTimers.set(lockKey, { timer, expiresAt })
  }

  async function resolveTokenFromAuth(auth, { forceRefresh = false, signal } = {}) {
    const cred = extractCredentialFromAuth(auth)
    if (!cred) return null

    if (cred.token && isTruncatedArenaAuthToken(cred.token)) {
      throw new Error(
        "Truncated arena-auth-prod-v1 cookie detected (only .0 chunk). Paste both arena-auth-prod-v1.0 and .1 together, or sign in via Browser Login / Email.",
      )
    }

    const lockKey = `${cred.authType}:${cred.accountId || cred.email || cred.token.slice(0, 24)}`
    const cached = memRotated.get(lockKey)
    const activeToken = cached?.token || cred.token
    const activeExpires = cached?.expiresAt || cred.expiresAt
    const activeExtra = cached?.extraCookies || cred.extraCookies
    const activeAccount = cached?.accountId || cred.accountId

    // Refresh while the current cookie is still valid: arena.ai's server-side rotation
    // (GET /api/me) no longer returns fresh chunks once the session has expired.
    const refreshLeadMs = Math.max(EXPIRY_SKEW_MS, REFRESH_LEAD_MS)
    const needsRefresh =
      forceRefresh ||
      !activeToken ||
      (activeExpires > 0 && Date.now() + refreshLeadMs >= activeExpires)

    if (needsRefresh) {
      const canRefresh = Boolean(
        (cred.email && cred.password) || decodeArenaAuthSessionToken(activeToken)?.refresh_token,
      )
      if (canRefresh) {
        const refreshed = await refreshCredential(
          { ...cred, token: activeToken, extraCookies: activeExtra },
          { signal },
        )
        if (refreshed?.token) {
          return {
            token: refreshed.token,
            expiresAt: refreshed.expiresAt,
            accountId: refreshed.accountId || activeAccount,
            extraCookies: refreshed.extraCookies || activeExtra,
          }
        }
      }
      // Never silently send an expired token: surface a clear, actionable error.
      if (activeToken && activeExpires > 0 && Date.now() + EXPIRY_SKEW_MS >= activeExpires) {
        throw new Error(
          cred.authType === "api"
            ? "Arena cookie session expired and could not be renewed. Paste a fresh arena-auth-prod-v1 cookie, or set the plugin's Supabase Anon Key option (or ARENA_SUPABASE_ANON_KEY) to enable direct refresh_token renewal."
            : "Arena session expired and could not be refreshed. Sign in again via Browser Login or Email/Password.",
        )
      }
    }

    if (!activeToken) return null
    return {
      token: activeToken,
      expiresAt: activeExpires,
      accountId: activeAccount,
      extraCookies: activeExtra,
    }
  }

  async function fetchLiveModels(_providerOrGetAuth, _ctx) {
    const list = await modelCatalog.refresh()
    return toMagpieModelsMap(list, { hidePremium: getHidePremium() })
  }

  return {
    async config(cfg) {
      cfg.provider = cfg.provider || {}
      const list = await modelCatalog.refresh()
      cfg.provider[PROVIDER_ID] = {
        id: PROVIDER_ID,
        name: "Arena Bridge",
        models: toMagpieModelsMap(list, { hidePremium: getHidePremium() }),
      }
    },

    provider: {
      id: PROVIDER_ID,
      async models(providerOrGetAuth, ctx) {
        return fetchLiveModels(providerOrGetAuth, ctx)
      },
    },

    auth: {
      provider: PROVIDER_ID,
      refreshLead: REFRESH_LEAD_MS,

      options: [
        {
          key: "tool_bridge",
          type: "boolean",
          default: true,
          label: "工具调用桥接 (Tool Bridge)",
          description: "通过 <client_tool_call> 流式桥接 OpenAI/Anthropic 工具调用（含 Magpie 转换后的 Codex custom/namespace 工具）。",
        },
        {
          key: "battle_free",
          type: "boolean",
          default: true,
          label: "Battle-Free 会话防盲测",
          description: "新对话自动搜索安全 UUIDv7，避开 arena.ai direct-battle 模式 10% 随机盲测。",
        },
        {
          key: "hide_premium",
          type: "boolean",
          default: false,
          label: "隐藏付费模型 (Premium)",
          description:
            "arena.ai 的 Premium 模型（名称带「Premium·付费」）只对有权限的账号开放，否则会被拒绝。开启后只列出免费模型。",
        },
        {
          key: "chromium_transport",
          type: "boolean",
          default: false,
          label: "强制 Chromium 传输层",
          description: "开启后强制走内置后台 Chromium 传输；关闭时自动优先 Chromium、无浏览器时回落直连。",
        },
        {
          key: "background_profile",
          type: "string",
          default: "trusted",
          label: "后台浏览器资料（验证码）",
          description: "reCAPTCHA v3 会给签发 token 的浏览器资料打分。默认用已登录的可信资料签发，避免 arena.ai 返回 403 recaptcha validation failed；改为 isolated 则使用全新隔离资料（分数低，可能 403）。也可通过 ARENA_BACKGROUND_PROFILE=isolated 设置。",
        },
        {
          key: "supabase_anon_key",
          type: "string",
          default: "",
          label: "Supabase Anon Key（可选）",
          description: "arena.ai 的公开 Supabase anon key。填写后即使 access_token 已过期，也能直接用 cookie 内的 refresh_token 向 Supabase 换取新会话（等同浏览器的续期逻辑）。也可通过 ARENA_SUPABASE_ANON_KEY 环境变量提供。",
        },
        {
          key: "browser_relogin",
          type: "boolean",
          default: false,
          label: "到期时静默浏览器重登（实验）",
          description: "所有刷新路径都失败时，用专用浏览器资料静默打开 arena.ai，尝试借助仍有效的 Google/第三方登录态重新签发会话。需要浏览器资料里保留该登录态。",
        },
      ],

      async refresh(auth) {
        const cred = extractCredentialFromAuth(auth)
        if (!cred) return undefined
        const refreshed = await refreshCredential(cred)
        if (!refreshed?.token) return undefined
        return {
          access: refreshed.token,
          refresh:
            cred.email && cred.password
              ? JSON.stringify({
                  email: cred.email,
                  password: cred.password,
                  extraCookies: refreshed.extraCookies || cred.extraCookies || {},
                })
              : cred.rawRefresh || refreshed.token,
          expires: refreshed.expiresAt,
        }
      },

      methods: [
        {
          type: "oauth",
          label: "浏览器一键登录 Arena (推荐 · 支持 Google / GitHub / 邮箱)",
          async authorize() {
            return {
              url: `${origin}/?mode=direct`,
              instructions:
                "即将打开独立浏览器窗口进入 arena.ai，请完成登录（支持 Google / GitHub / 邮箱），登录成功后会自动保存会话并关闭窗口。",
              method: "auto",
              async callback(_input, { signal } = {}) {
                try {
                  const combinedSignal = signal
                    ? AbortSignal.any([signal, AbortSignal.timeout(5 * 60 * 1000)])
                    : AbortSignal.timeout(5 * 60 * 1000)
                  const res = await browserLoginImpl({ origin, signal: combinedSignal })
                  if (!res?.token) {
                    return { type: "failed", error: "Arena browser sign-in returned no session token." }
                  }
                  return {
                    type: "success",
                    access: res.token,
                    refresh: JSON.stringify({ extraCookies: res.extraCookies || {} }),
                    expires: res.expiresAt || Date.now() + 55 * 60 * 1000,
                    ...(res.accountId ? { accountId: res.accountId } : {}),
                  }
                } catch (err) {
                  return {
                    type: "failed",
                    error: redactSecrets(err?.message || String(err || "Arena browser sign-in failed")),
                  }
                }
              },
            }
          },
        },
        {
          type: "oauth",
          label: "Arena 邮箱 + 密码登录 (支持自动续期)",
          prompts: [
            {
              type: "text",
              key: "email",
              message: "Arena 账号邮箱 / Arena account email",
              placeholder: "you@example.com",
              validate: (value) => {
                const v = typeof value === "string" ? value.trim() : ""
                if (!v || !v.includes("@")) return "请输入有效的邮箱地址 / Enter a valid email"
                return undefined
              },
            },
            {
              type: "password",
              key: "password",
              message: "Arena 账号密码 / Arena account password",
              placeholder: "••••••••",
              validate: (value) => {
                const v = typeof value === "string" ? value.trim() : ""
                if (!v) return "请输入密码 / Enter your password"
                return undefined
              },
            },
          ],
          async authorize(inputs = {}) {
            const email = String(inputs.email || "").trim()
            const password = String(inputs.password || "").trim()
            return {
              url: `${origin}/`,
              instructions: "正在通过 arena.ai 邮箱接口验证并获取会话 Cookie...",
              method: "auto",
              async callback(_input, { signal } = {}) {
                if (!email || !password) {
                  return { type: "failed", error: "Missing email or password for Arena sign-in." }
                }
                try {
                  const res = await authClient.signInWithEmail({ email, password, signal })
                  return {
                    type: "success",
                    access: res.token,
                    refresh: JSON.stringify({
                      email,
                      password,
                      extraCookies: res.extraCookies || {},
                    }),
                    expires: res.expiresAt,
                    accountId: res.accountId || email,
                  }
                } catch (err) {
                  return {
                    type: "failed",
                    error: redactSecrets(err?.message || String(err || "Arena email sign-in failed")),
                  }
                }
              },
            }
          },
        },
        {
          type: "api",
          label: "手动粘贴 Arena Cookie / Token (支持 .0+.1 分片自动合并)",
          placeholder: "Paste Cookie header, Cookie-Editor JSON, or combined base64-... token",
        },
      ],

      async loader(getAuth) {
        const auth = await getAuth().catch(() => undefined)
        if (!auth) return {}
        scheduleProactiveRefresh(auth)

        const resolveAuth = async ({ forceRefresh = false, signal } = {}) => {
          const latestAuth = (await getAuth().catch(() => undefined)) || auth
          return resolveTokenFromAuth(latestAuth, { forceRefresh, signal })
        }

        return {
          baseURL: "https://arena.local/v1",
          apiKey: "arena-bridge",
          fetch: arenaClient.createProviderFetch(resolveAuth),
        }
      },
    },
  }
}
