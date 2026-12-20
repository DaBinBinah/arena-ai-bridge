#!/usr/bin/env node
import crypto from "node:crypto"
import fs from "node:fs"
import http from "node:http"
import path from "node:path"
import readline from "node:readline/promises"
import { stdin as input, stdout as output } from "node:process"
import {
  ARENA_ORIGIN,
  createArenaAuthClient,
  defaultStateDir,
  extractAuthExpiryMs,
  isTruncatedArenaAuthToken,
  normalizeArenaAuthInput,
} from "../src/arena-auth.mjs"
import { createArenaClient } from "../src/arena-client.mjs"
import { createModelCatalog } from "../src/arena-models.mjs"
import {
  chromiumAvailable,
  closeSharedChromiumTransport,
  getSharedChromiumTransport,
  OFFSCREEN_WINDOW_ARGS,
  interactiveBrowserLogin,
} from "../src/chromium-fetch.mjs"

const DEFAULT_HOST = "127.0.0.1"
const DEFAULT_PORT = 28191
const MAX_BODY_BYTES = 20 * 1024 * 1024
const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "::1", "[::1]"])

export function isLoopbackHost(host) {
  return LOOPBACK_HOSTS.has(String(host || "").trim().toLowerCase())
}

export function isAllowedHostHeader(hostHeader) {
  const raw = String(hostHeader || "").trim().toLowerCase()
  if (!raw) return false
  if (raw.startsWith("[::1]")) {
    const rest = raw.slice(5)
    return rest === "" || /^:\d+$/.test(rest)
  }
  const [hostname, port] = raw.split(":")
  if (port !== undefined && !/^\d+$/.test(port)) return false
  return hostname === "127.0.0.1" || hostname === "localhost"
}

export function isAllowedOrigin(originHeader, allowlist = []) {
  if (originHeader === undefined || originHeader === "") return true
  const raw = String(originHeader).trim()
  if (!raw || raw.toLowerCase() === "null") return false
  return allowlist.includes(raw)
}

function timingSafeMatch(expected, actual) {
  if (!expected || !actual) return false
  const a = Buffer.from(expected, "utf8")
  const b = Buffer.from(actual, "utf8")
  if (a.length !== b.length) return false
  return crypto.timingSafeEqual(a, b)
}

function extractCallerKey(headers) {
  const xApiKey = typeof headers["x-api-key"] === "string" ? headers["x-api-key"].trim() : ""
  if (xApiKey) return xApiKey
  const auth = typeof headers.authorization === "string" ? headers.authorization.trim() : ""
  if (auth.toLowerCase().startsWith("bearer ")) return auth.slice(7).trim()
  return ""
}

async function readBoundedBody(req, limitBytes) {
  const chunks = []
  let total = 0
  for await (const chunk of req) {
    total += chunk.length
    if (total > limitBytes) {
      throw Object.assign(new Error(`Request body exceeds ${limitBytes} byte limit`), { status: 413 })
    }
    chunks.push(chunk)
  }
  return Buffer.concat(chunks)
}

export function createStandaloneApiServer({
  host = DEFAULT_HOST,
  port = DEFAULT_PORT,
  apiKey = "",
  allowedOrigins = [],
  arenaClient,
  modelCatalog,
  resolveAuth,
} = {}) {
  const loopback = isLoopbackHost(host)
  const effectiveKey = String(apiKey || "").trim()
  if (!loopback && !effectiveKey) {
    throw new Error("Refusing to bind non-loopback address without an explicit --api-key / ARENA_BRIDGE_API_KEY.")
  }
  const requiredKey = effectiveKey || `ab_${crypto.randomBytes(24).toString("hex")}`

  const server = http.createServer(async (req, res) => {
    try {
      // 1) Host header validation (DNS rebinding protection) on loopback
      if (loopback && !isAllowedHostHeader(req.headers.host)) {
        res.writeHead(403, { "content-type": "application/json" })
        res.end(JSON.stringify({ error: { message: "Forbidden Host header" } }))
        return
      }

      // 2) Origin header validation (CSRF protection; rejects null & unlisted origins)
      if (!isAllowedOrigin(req.headers.origin, allowedOrigins)) {
        res.writeHead(403, { "content-type": "application/json" })
        res.end(JSON.stringify({ error: { message: "Forbidden Origin header" } }))
        return
      }

      const urlObj = new URL(req.url || "/", `http://${req.headers.host || "127.0.0.1"}`)
      const pathname = urlObj.pathname

      // 3) Health check (never returns keys, cookies, or secrets)
      if (pathname === "/health" && req.method === "GET") {
        res.writeHead(200, { "content-type": "application/json" })
        res.end(JSON.stringify({ ok: true, service: "arena-bridge" }))
        return
      }

      // 4) API key check (always required)
      const callerKey = extractCallerKey(req.headers)
      if (!timingSafeMatch(requiredKey, callerKey)) {
        res.writeHead(401, { "content-type": "application/json" })
        res.end(JSON.stringify({ error: { message: "Unauthorized: valid API key required" } }))
        return
      }

      // 5) POST requires JSON Content-Type
      if (req.method === "POST") {
        const ct = String(req.headers["content-type"] || "").toLowerCase()
        if (!ct.includes("application/json")) {
          res.writeHead(415, { "content-type": "application/json" })
          res.end(JSON.stringify({ error: { message: "Content-Type must be application/json" } }))
          return
        }
      }

      if (pathname === "/v1/models" && req.method === "GET") {
        const list = modelCatalog ? await modelCatalog.refresh() : []
        res.writeHead(200, { "content-type": "application/json" })
        res.end(
          JSON.stringify({
            object: "list",
            data: list.map((m) => ({ id: m.id, object: "model", owned_by: m.organization || "arena" })),
          }),
        )
        return
      }

      if ((pathname === "/v1/chat/completions" || pathname === "/v1/messages") && req.method === "POST") {
        const rawBuf = await readBoundedBody(req, MAX_BODY_BYTES)
        let body
        try {
          body = JSON.parse(rawBuf.toString("utf8"))
        } catch {
          res.writeHead(400, { "content-type": "application/json" })
          res.end(JSON.stringify({ error: { message: "Invalid JSON body" } }))
          return
        }

        const ac = new AbortController()
        req.on("close", () => ac.abort())

        const webResp =
          pathname === "/v1/messages"
            ? await arenaClient.handleAnthropicMessages(body, resolveAuth, { signal: ac.signal })
            : await arenaClient.handleOpenAIChat(body, resolveAuth, { signal: ac.signal })

        const outHeaders = {}
        webResp.headers.forEach((v, k) => {
          outHeaders[k] = v
        })
        res.writeHead(webResp.status, outHeaders)
        if (!webResp.body) {
          res.end()
          return
        }
        const reader = webResp.body.getReader()
        while (true) {
          const { done, value } = await reader.read()
          if (done) break
          res.write(Buffer.from(value))
        }
        res.end()
        return
      }

      res.writeHead(404, { "content-type": "application/json" })
      res.end(JSON.stringify({ error: { message: "Not found" } }))
    } catch (err) {
      const status = Number(err?.status) || 500
      if (!res.headersSent) {
        res.writeHead(status, { "content-type": "application/json" })
      }
      res.end(JSON.stringify({ error: { message: err?.message || "Internal server error" } }))
    }
  })

  return { server, apiKey: requiredKey, host, port }
}

function parseArgs(argv) {
  const opts = {
    host: DEFAULT_HOST,
    port: DEFAULT_PORT,
    apiKey: process.env.ARENA_BRIDGE_API_KEY || "",
    login: false,
    browserLogin: false,
    help: false,
  }
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]
    if (arg === "--help" || arg === "-h") opts.help = true
    else if (arg === "--login") opts.login = true
    else if (arg === "--browser-login") opts.browserLogin = true
    else if (arg === "--host" && argv[i + 1]) opts.host = argv[++i]
    else if (arg === "--port" && argv[i + 1]) opts.port = Number(argv[++i]) || DEFAULT_PORT
    else if (arg === "--api-key" && argv[i + 1]) opts.apiKey = argv[++i]
  }
  return opts
}

function credsFilePath() {
  return path.join(defaultStateDir(), "credentials.json")
}

function loadSavedCreds() {
  try {
    return JSON.parse(fs.readFileSync(credsFilePath(), "utf8"))
  } catch {
    return null
  }
}

function saveCreds(creds) {
  const dir = defaultStateDir()
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 })
  fs.writeFileSync(credsFilePath(), JSON.stringify(creds, null, 2), { mode: 0o600 })
}

async function runCli() {
  const opts = parseArgs(process.argv.slice(2))
  if (opts.help) {
    console.log(`Usage: arena-bridge-api [options]
  --host <addr>      Bind address (default: 127.0.0.1)
  --port <num>       Listen port (default: 28191)
  --api-key <key>    API key (auto-generated if omitted on loopback; required for non-loopback)
  --browser-login    Open a Chromium window to sign in to arena.ai and save session
  --login            Sign in via email/password or paste Cookie interactively`)
    return
  }

  const authClient = createArenaAuthClient({ origin: ARENA_ORIGIN })

  if (opts.browserLogin) {
    console.log("Opening browser for arena.ai sign-in...")
    const res = await interactiveBrowserLogin({ origin: ARENA_ORIGIN })
    saveCreds(res)
    console.log(`Saved Arena session for ${res.accountId || "account"} to ${credsFilePath()}`)
    return
  }

  if (opts.login) {
    const rl = readline.createInterface({ input, output })
    try {
      const mode = (await rl.question("Sign-in method ([1] Email+Password, [2] Paste Cookie): ")).trim()
      if (mode === "2") {
        const raw = (await rl.question("Paste arena-auth-prod-v1 cookie or header: ")).trim()
        const norm = normalizeArenaAuthInput(raw)
        if (!norm.token || isTruncatedArenaAuthToken(norm.token)) {
          throw new Error("Invalid or truncated arena-auth-prod-v1 cookie.")
        }
        saveCreds(norm)
        console.log(`Saved cookie to ${credsFilePath()}`)
      } else {
        const email = (await rl.question("Arena email: ")).trim()
        const password = (await rl.question("Arena password: ")).trim()
        const res = await authClient.signInWithEmail({ email, password })
        saveCreds({ ...res, email, password })
        console.log(`Signed in as ${res.accountId || email} and saved to ${credsFilePath()}`)
      }
    } finally {
      rl.close()
    }
    return
  }

  const modelCatalog = createModelCatalog({ origin: ARENA_ORIGIN })
  const arenaClient = createArenaClient({
    origin: ARENA_ORIGIN,
    modelCatalog,
    getChromiumTransport: () => (chromiumAvailable() ? getSharedChromiumTransport({ origin: ARENA_ORIGIN, headless: false, extraArgs: OFFSCREEN_WINDOW_ARGS }) : null),
  })

  const resolveAuth = async ({ forceRefresh = false, signal } = {}) => {
    const saved = loadSavedCreds()
    if (!saved) return null
    if (forceRefresh && saved.email && saved.password) {
      const refreshed = await authClient.signInWithEmail({
        email: saved.email,
        password: saved.password,
        extraCookies: saved.extraCookies || {},
        signal,
      })
      const updated = { ...saved, ...refreshed }
      saveCreds(updated)
      return updated
    }
    return {
      ...saved,
      // arena.ai refreshed the session in the browser: save it, since the old refresh
      // token is now retired and replaying it would revoke the login session.
      onTokenRotated: (token) => {
        const latest = loadSavedCreds() || saved
        saveCreds({
          ...latest,
          token,
          expiresAt: extractAuthExpiryMs(token) || latest.expiresAt,
        })
      },
    }
  }

  const { server, apiKey } = createStandaloneApiServer({
    host: opts.host,
    port: opts.port,
    apiKey: opts.apiKey,
    arenaClient,
    modelCatalog,
    resolveAuth,
  })

  server.listen(opts.port, opts.host, () => {
    console.log(`arena-bridge-api listening on http://${opts.host}:${opts.port}`)
    if (!opts.apiKey) {
      console.log(`Generated API key: ${apiKey}`)
    }
  })

  const shutdown = () => {
    closeSharedChromiumTransport()
    server.close(() => process.exit(0))
  }
  process.on("SIGINT", shutdown)
  process.on("SIGTERM", shutdown)
}

if (import.meta.url === `file://${process.argv[1]}`) {
  runCli().catch((err) => {
    console.error(err?.message || err)
    process.exit(1)
  })
}
