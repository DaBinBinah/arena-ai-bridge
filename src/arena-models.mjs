import { ARENA_ORIGIN, DEFAULT_USER_AGENT, fetchViaNodeHttp, hasProxyEnv, isCloudflareChallenge } from "./arena-auth.mjs"

export const MODEL_CATALOG_PATH = "/nextjs-api/model-catalog"
const CACHE_TTL_MS = 15 * 60 * 1000

const ARENA_SECTION_TO_MODALITY = {
  text: "chat",
  vision: "chat",
  document: "chat",
  code: "webdev",
  "image-to-code": "webdev",
  "text-to-image": "image",
  "image-edit": "image",
  "multi-image-edit": "image",
  search: "search",
  "text-to-video": "video",
  "image-to-video": "video",
  "video-to-video": "video",
}

// Minimal fallback catalog used only if live /nextjs-api/model-catalog is unreachable
export const FALLBACK_MODELS = Object.freeze([
  {
    id: "claude-opus-5.5-high",
    upstreamId: "claude-opus-5.5-high",
    name: "claude-opus-5.5-high",
    premium: true,
    modality: "chat",
    attachment: true,
    reasoning: true,
    temperature: true,
    tool_call: true,
    limit: { context: 200_000, output: 16_384 },
    modalities: { input: ["text", "image"], output: ["text"] },
  },
  {
    id: "claude-sonnet-5-5-high",
    upstreamId: "claude-sonnet-5-5-high",
    name: "claude-sonnet-5-5-high",
    premium: false,
    modality: "chat",
    attachment: true,
    reasoning: true,
    temperature: true,
    tool_call: true,
    limit: { context: 200_000, output: 16_384 },
    modalities: { input: ["text", "image"], output: ["text"] },
  },
  {
    id: "gemini-4-carbon-high",
    upstreamId: "gemini-4-carbon-high",
    name: "gemini-4-carbon-high",
    premium: true,
    modality: "chat",
    attachment: true,
    reasoning: true,
    temperature: true,
    tool_call: true,
    limit: { context: 200_000, output: 16_384 },
    modalities: { input: ["text", "image"], output: ["text"] },
  },
  {
    id: "gpt-6.2-astra-max",
    upstreamId: "gpt-6.2-astra-max",
    name: "gpt-6.2-astra-max",
    modality: "chat",
    attachment: true,
    reasoning: true,
    temperature: true,
    tool_call: true,
    limit: { context: 200_000, output: 16_384 },
    modalities: { input: ["text", "image"], output: ["text"] },
  },
])

export function normalizeModelId(rawId, providerId = "arena") {
  const s = String(rawId || "").trim()
  if (!s) return ""
  const prefix = `${providerId}/`
  if (s.toLowerCase().startsWith(prefix.toLowerCase())) {
    return s.slice(prefix.length).trim()
  }
  return s
}

export function parseModelCatalogSections(sections) {
  if (!Array.isArray(sections)) return []
  const byPublicName = new Map()

  for (const section of sections) {
    if (!section || typeof section !== "object") continue
    const models = section.models
    if (!Array.isArray(models) || models.length === 0) continue
    const arenaName = String(section.arena || "text")
    const modality = ARENA_SECTION_TO_MODALITY[arenaName] || "chat"

    for (const m of models) {
      if (!m || typeof m !== "object") continue
      const publicName = String(m.publicName || m.name || m.id || "").trim()
      const upstreamId = String(m.id || publicName).trim()
      if (!publicName || !upstreamId) continue

      const caps = m.capabilities && typeof m.capabilities === "object" ? m.capabilities : {}
      const inCaps = Array.isArray(caps.inputCapabilities)
        ? caps.inputCapabilities
        : Object.keys(caps.inputCapabilities || {})
      const outCaps = Array.isArray(caps.outputCapabilities)
        ? caps.outputCapabilities
        : Object.keys(caps.outputCapabilities || {})

      const supportsImageIn = inCaps.includes("image") || arenaName === "vision"
      const supportsImageOut = outCaps.includes("image") || modality === "image"
      const supportsReasoning =
        /thinking|reason|high|max|o1|o3|o4|r1|opus|sonnet|gemini-3|gemini-4|gpt-5|gpt-6/i.test(publicName)

      const existing = byPublicName.get(publicName)
      if (!existing) {
        byPublicName.set(publicName, {
          id: publicName,
          upstreamId,
          name: publicName,
          organization: String(m.organization || ""),
          // arena.ai's own tier flag: premium models are refused for accounts without access
          // ("Selected model is not available for user selection"). Unknown -> null.
          premium: typeof m.premium === "boolean" ? m.premium : null,
          modality,
          attachment: supportsImageIn,
          reasoning: supportsReasoning,
          temperature: true,
          tool_call: modality === "chat" || modality === "webdev" || modality === "search",
          limit: {
            context: Number(m.contextLength) || 128_000,
            output: Number(m.maxOutputTokens) || 16_384,
          },
          modalities: {
            input: supportsImageIn ? ["text", "image"] : ["text"],
            output: supportsImageOut ? ["text", "image"] : ["text"],
          },
        })
      } else {
        // Prefer chat/webdev modality over secondary sections when a model appears in multiple arenas
        if (arenaName === "text") {
          existing.modality = "chat"
          existing.upstreamId = upstreamId
        }
        if (m.premium === true) existing.premium = true
        else if (m.premium === false && existing.premium === null) existing.premium = false
        if (supportsImageIn) {
          existing.attachment = true
          if (!existing.modalities.input.includes("image")) existing.modalities.input.push("image")
        }
      }
    }
  }

  return [...byPublicName.values()]
}

export const PREMIUM_LABEL = "Premium·付费"

/** Display name shown in Magpie: premium models carry a visible tier label. */
export function modelDisplayName(m) {
  const base = m?.name || m?.id || ""
  return m?.premium === true ? `${base} (${PREMIUM_LABEL})` : base
}

export function toMagpieModelsMap(modelList, { hidePremium = false } = {}) {
  const out = {}
  for (const m of modelList || []) {
    if (!m?.id) continue
    if (hidePremium && m.premium === true) continue
    out[m.id] = {
      id: m.id,
      name: modelDisplayName(m),
      // Magpie reads `free` from plugin models (free badge, `free:arena/*` routing)
      free: m.premium === false,
      attachment: Boolean(m.attachment),
      reasoning: Boolean(m.reasoning),
      temperature: m.temperature !== false,
      tool_call: m.tool_call !== false,
      limit: m.limit || { context: 128_000, output: 16_384 },
      modalities: m.modalities || { input: ["text"], output: ["text"] },
    }
  }
  return out
}

export function createModelCatalog({
  fetchImpl = globalThis.fetch,
  origin = ARENA_ORIGIN,
  ttlMs = CACHE_TTL_MS,
} = {}) {
  const baseOrigin = String(origin || ARENA_ORIGIN).replace(/\/+$/, "")
  let cachedList = null
  let cachedAt = 0
  let inflight = null

  async function refresh({ force = false, signal } = {}) {
    if (!force && cachedList && Date.now() - cachedAt < ttlMs) {
      return cachedList
    }
    if (inflight) return inflight

    inflight = (async () => {
      try {
        const url = `${baseOrigin}${MODEL_CATALOG_PATH}`
        const init = {
          method: "GET",
          headers: {
            Accept: "application/json",
            "User-Agent": DEFAULT_USER_AGENT,
          },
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
          }
        }
        if (!resp.ok) throw new Error(`HTTP ${resp.status}`)
        const json = await resp.json()
        const parsed = parseModelCatalogSections(json)
        if (parsed.length > 0) {
          cachedList = parsed
          cachedAt = Date.now()
          return parsed
        }
      } catch {
        // fall back to cached or static list
      }
      return cachedList || [...FALLBACK_MODELS]
    })().finally(() => {
      inflight = null
    })

    return inflight
  }

  async function resolveModel(requestedId, { providerId = "arena", signal } = {}) {
    const clean = normalizeModelId(requestedId, providerId)
    const list = await refresh({ signal })
    if (!clean) return list[0] || FALLBACK_MODELS[0]

    // 1) Exact match on publicName or upstream UUID
    const exact = list.find((m) => m.id === clean || m.upstreamId === clean)
    if (exact) return exact

    // 2) Case-insensitive match
    const lower = clean.toLowerCase()
    const ci = list.find((m) => m.id.toLowerCase() === lower || m.upstreamId.toLowerCase() === lower)
    if (ci) return ci

    // 3) Partial substring match
    const partial = list.find((m) => m.id.toLowerCase().includes(lower))
    if (partial) return partial

    // 4) Pass through unknown ID directly so newly released Arena models still work
    return {
      id: clean,
      upstreamId: clean,
      name: clean,
      modality: "chat",
      attachment: false,
      reasoning: false,
      temperature: true,
      tool_call: true,
      limit: { context: 128_000, output: 16_384 },
      modalities: { input: ["text"], output: ["text"] },
    }
  }

  return {
    refresh,
    resolveModel,
    getCached: () => cachedList || [...FALLBACK_MODELS],
  }
}
