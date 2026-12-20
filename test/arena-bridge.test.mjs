import assert from "node:assert/strict"
import fs from "node:fs"
import http from "node:http"
import os from "node:os"
import path from "node:path"
import test from "node:test"
import * as pluginModule from "../index.mjs"
import {
  ARENA_AUTH_COOKIE_CHUNK_SIZE,
  buildArenaCookieHeader,
  decodeArenaAuthSessionToken,
  encodeArenaAuthSessionToken,
  formatArenaAuthCookiePairs,
  isFresherSameSession,
  isTruncatedArenaAuthToken,
  normalizeArenaAuthInput,
  redactSecrets,
} from "../src/arena-auth.mjs"
import { buildFullPrompt, createArenaClient } from "../src/arena-client.mjs"
import {
  ArenaChromiumTransport,
  browserCandidates,
  buildUserAgentOverride,
  clearArenaCookies,
  findChromiumBinary,
  isOrphanPid,
  defaultChromiumProfileDir,
  defaultHeadlessProfileDir,
  findHeadlessChromiumPids,
  isTransientContextError,
  readDevToolsActivePort,
  shouldCloseSharedTransportForLogin,
} from "../src/chromium-fetch.mjs"
import { createModelCatalog, normalizeModelId, parseModelCatalogSections, toMagpieModelsMap } from "../src/arena-models.mjs"
import { createArenaProviderHooks, PROVIDER_ID } from "../src/provider.mjs"
import { explainArenaError } from "../src/stream-parse.mjs"
import { createToolCallSplitter } from "../src/tool-bridge.mjs"
import { countSafeDirectBattleTurns, pickDirectBattleSafeSessionId, uuid7 } from "../src/uuid7.mjs"
import { createStandaloneApiServer } from "../bin/arena-bridge-api.mjs"

function makeFakeSessionToken(overrides = {}) {
  const payload = {
    access_token: "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyLTEiLCJlbWFpbCI6InRlc3RAZXhhbXBsZS5jb20iLCJleHAiOjQxMDI0NDQ4MDB9.sig",
    refresh_token: "rt_fake_12345",
    expires_at: 4102444800,
    user: { id: "user-1", email: "test@example.com" },
    ...overrides,
  }
  return encodeArenaAuthSessionToken(payload)
}

function makeLongSessionToken() {
  return makeFakeSessionToken({ padding: "x".repeat(ARENA_AUTH_COOKIE_CHUNK_SIZE + 500) })
}

test("1. Export contract: index.mjs exports ONLY functions", () => {
  const keys = Object.keys(pluginModule)
  assert.ok(keys.length >= 1)
  for (const key of keys) {
    assert.equal(typeof pluginModule[key], "function", `Export "${key}" must be a function`)
  }
})

test("2. Option keys match Magpie regex and toggle dynamically per request", async () => {
  const optKeyRe = /^[a-z0-9_-]{1,40}$/
  let toolBridgeOpt = true
  const capturedBodies = []

  const fakeFetch = async (url, init) => {
    if (String(url).includes("/model-catalog")) {
      return new Response(
        JSON.stringify([{ arena: "text", models: [{ id: "m-1", publicName: "claude-opus-5.5-high" }] }]),
        { status: 200, headers: { "content-type": "application/json" } },
      )
    }
    capturedBodies.push(JSON.parse(init.body))
    return new Response('a0:"ok"\nad:{"finishReason":"stop"}\n', {
      status: 200,
      headers: { "content-type": "text/plain; charset=utf-8" },
    })
  }

  const hooks = createArenaProviderHooks(
    {
      magpie: {
        option: (_provider, key) => (key === "tool_bridge" ? toolBridgeOpt : undefined),
      },
    },
    { fetchImpl: fakeFetch, getChromiumTransport: () => null },
  )

  for (const opt of hooks.auth.options) {
    assert.match(opt.key, optKeyRe, `Option key ${opt.key} must be snake_case`)
  }

  const token = makeFakeSessionToken()
  const loaded = await hooks.auth.loader(async () => ({ type: "api", key: token }))

  const reqBody = {
    model: "arena/claude-opus-5.5-high",
    stream: false,
    messages: [{ role: "user", content: "hi" }],
    tools: [{ type: "function", function: { name: "get_weather", parameters: { type: "object" } } }],
  }

  await loaded.fetch("https://arena.local/v1/chat/completions", {
    method: "POST",
    body: JSON.stringify(reqBody),
  })
  assert.ok(capturedBodies[0].userMessage.content.includes("<client_tools>"))

  // Dynamically toggle tool_bridge OFF after loader() was already created
  toolBridgeOpt = false
  await loaded.fetch("https://arena.local/v1/chat/completions", {
    method: "POST",
    body: JSON.stringify({ ...reqBody, messages: [{ role: "user", content: "second turn" }] }),
  })
  assert.ok(!capturedBodies[1].userMessage.content.includes("<client_tools>"))
})

test("3. Cookie chunking, normalization, and truncated .0 detection", () => {
  const longToken = makeLongSessionToken()
  const pairs = formatArenaAuthCookiePairs(longToken)
  assert.equal(pairs.length, 2)
  assert.equal(pairs[0][0], "arena-auth-prod-v1.0")
  assert.equal(pairs[1][0], "arena-auth-prod-v1.1")

  const header = buildArenaCookieHeader(longToken, { cf_clearance: "cf_ok" })
  const fromHeader = normalizeArenaAuthInput(header)
  assert.equal(fromHeader.token, longToken)
  assert.equal(fromHeader.extraCookies.cf_clearance, "cf_ok")

  const fromJsonArr = normalizeArenaAuthInput(
    JSON.stringify([
      { name: "arena-auth-prod-v1.1", value: pairs[1][1] },
      { name: "arena-auth-prod-v1.0", value: pairs[0][1] },
    ]),
  )
  assert.equal(fromJsonArr.token, longToken)
  assert.ok(decodeArenaAuthSessionToken(fromJsonArr.token)?.access_token)

  // Truncated .0 only must be flagged
  assert.equal(isTruncatedArenaAuthToken(pairs[0][1]), true)
  assert.equal(isTruncatedArenaAuthToken(longToken), false)
})

test("4. Battle-Free UUIDv7 generates monotonic v7 IDs that dodge direct-battle", () => {
  const a = uuid7()
  const b = uuid7()
  assert.match(a, /^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/)
  assert.ok(b.slice(0, 13) >= a.slice(0, 13))

  const picked = pickDirectBattleSafeSessionId({ targetTurns: 40, budgetMs: 3000 })
  assert.ok(picked.safeTurns >= 40, `Expected >=40 safe turns, got ${picked.safeTurns}`)
  assert.ok(countSafeDirectBattleTurns(picked.sessionId, { maxTurns: 40 }) >= 40)
})

test("5. Token refresh single-flight lock and client.auth.set persistence", async () => {
  let signInCalls = 0
  const persisted = []
  const freshToken = makeFakeSessionToken({ user: { id: "u2", email: "user@example.com" } })

  const fakeFetch = async (url) => {
    if (String(url).includes("/sign-in/email")) {
      signInCalls += 1
      await new Promise((r) => setTimeout(r, 30))
      const pairs = formatArenaAuthCookiePairs(freshToken)
      const headers = new Headers({ "content-type": "application/json" })
      for (const [k, v] of pairs) headers.append("set-cookie", `${k}=${v}; Path=/; Secure`)
      return new Response(JSON.stringify({ success: true }), { status: 200, headers })
    }
    return new Response("[]", { status: 200, headers: { "content-type": "application/json" } })
  }

  const hooks = createArenaProviderHooks(
    {
      client: {
        auth: {
          set: async (arg) => {
            persisted.push(arg)
          },
        },
      },
    },
    { fetchImpl: fakeFetch, getChromiumTransport: () => null },
  )

  const expiredAuth = {
    type: "oauth",
    access: makeFakeSessionToken({ expires_at: 1000 }),
    refresh: JSON.stringify({ email: "user@example.com", password: "secret" }),
    expires: 1000,
    accountId: "user@example.com",
  }

  const [r1, r2] = await Promise.all([hooks.auth.refresh(expiredAuth), hooks.auth.refresh(expiredAuth)])
  assert.equal(signInCalls, 1, "Concurrent refreshes must share one upstream sign-in")
  assert.equal(r1.access, freshToken)
  assert.equal(r2.access, freshToken)
  assert.equal(persisted.length, 1)
  assert.equal(persisted[0].path.id, PROVIDER_ID)
  assert.equal(persisted[0].body.access, freshToken)
})

test("6. OAuth / browser login error surface always includes non-empty redacted error", async () => {
  const secretToken = makeFakeSessionToken()
  const hooks = createArenaProviderHooks(
    {},
    {
      interactiveBrowserLogin: async () => {
        throw new Error(`Browser failed with cookie ${secretToken}`)
      },
      fetchImpl: async () => new Response("[]", { status: 200 }),
    },
  )

  const browserMethod = hooks.auth.methods[0]
  const flow1 = await browserMethod.authorize()
  const res1 = await flow1.callback()
  assert.equal(res1.type, "failed")
  assert.ok(res1.error.length > 0)
  assert.ok(!res1.error.includes(secretToken), "Error must redact tokens")

  const emailMethod = hooks.auth.methods[1]
  const flow2 = await emailMethod.authorize({ email: "", password: "" })
  const res2 = await flow2.callback()
  assert.equal(res2.type, "failed")
  assert.match(res2.error, /Missing email or password/i)
})

test("7. OpenAI & Anthropic streaming/non-streaming + first-event a3 error mapping + 401 retry", async () => {
  const hits = []
  let mode = "ok"

  const fakeServer = http.createServer(async (req, res) => {
    const chunks = []
    for await (const c of req) chunks.push(c)
    const bodyText = Buffer.concat(chunks).toString("utf8")
    hits.push({ url: req.url, cookie: req.headers.cookie || "", body: bodyText ? JSON.parse(bodyText) : null })

    if (req.url === "/nextjs-api/model-catalog") {
      res.writeHead(200, { "content-type": "application/json" })
      res.end(
        JSON.stringify([
          { arena: "text", models: [{ id: "uuid-claude", publicName: "claude-opus-5.5-high" }] },
        ]),
      )
      return
    }

    if (mode === "immediate_503") {
      res.writeHead(200, { "content-type": "text/plain" })
      res.end('a3:"model.unavailable: backend offline"\n')
      return
    }

    if (mode === "first_401") {
      mode = "ok"
      res.writeHead(401, { "content-type": "application/json" })
      res.end(JSON.stringify({ message: "User not found" }))
      return
    }

    res.writeHead(200, { "content-type": "text/plain; charset=utf-8" })
    res.write('ag:"Let me think."\n')
    res.write('a0:"Hello "\n')
    res.write('a0:"world!"\n')
    res.write('ac:{"toolCallId":"citation-source","argsTextDelta":"{\\"source\\":{\\"title\\":\\"Arena\\",\\"url\\":\\"https://arena.ai\\"}}"}\n')
    res.write('ad:{"finishReason":"stop"}\n')
    res.end()
  })

  await new Promise((r) => fakeServer.listen(0, "127.0.0.1", r))
  const port = fakeServer.address().port
  const origin = `http://127.0.0.1:${port}`

  try {
    const catalog = createModelCatalog({ origin })
    const client = createArenaClient({
      origin,
      modelCatalog: catalog,
      getChromiumTransport: () => null,
      getTransportMode: () => "node",
    })

    let refreshCount = 0
    const resolveAuth = async ({ forceRefresh }) => {
      if (forceRefresh) refreshCount += 1
      return { token: makeFakeSessionToken(), accountId: "acc-1" }
    }

    // 7a. OpenAI non-streaming
    const r1 = await client.handleOpenAIChat(
      { model: "arena/claude-opus-5.5-high", stream: false, messages: [{ role: "user", content: "Hi" }] },
      resolveAuth,
    )
    assert.equal(r1.status, 200)
    const j1 = await r1.json()
    assert.equal(j1.choices[0].message.reasoning_content, "Let me think.")
    assert.ok(j1.choices[0].message.content.includes("Hello world!"))
    assert.ok(j1.choices[0].message.content.includes("https://arena.ai"))

    // 7b. Follow-up reuses post-to-evaluation/{sessionId}
    const r2 = await client.handleOpenAIChat(
      {
        model: "claude-opus-5.5-high",
        stream: true,
        messages: [
          { role: "user", content: "Hi" },
          { role: "assistant", content: "Hello world!" },
          { role: "user", content: "Follow up" },
        ],
      },
      resolveAuth,
    )
    assert.equal(r2.status, 200)
    const sseText = await r2.text()
    assert.ok(sseText.includes('"reasoning_content":"Let me think."'))
    assert.ok(sseText.includes("data: [DONE]"))
    assert.ok(hits.at(-1).url.startsWith("/nextjs-api/stream/post-to-evaluation/"))

    // 7c. Anthropic streaming
    const r3 = await client.handleAnthropicMessages(
      { model: "claude-opus-5.5-high", stream: true, messages: [{ role: "user", content: "Anthropic test" }] },
      resolveAuth,
    )
    assert.equal(r3.status, 200)
    const anthSse = await r3.text()
    assert.ok(anthSse.includes("event: message_start"))
    assert.ok(anthSse.includes("thinking_delta"))
    assert.ok(anthSse.includes("text_delta"))
    assert.ok(anthSse.includes("event: message_stop"))

    // 7d. First-event a3: error maps to HTTP 503 instead of HTTP 200 SSE
    mode = "immediate_503"
    const r4 = await client.handleOpenAIChat(
      { model: "claude-opus-5.5-high", stream: true, messages: [{ role: "user", content: "Unavailable test" }] },
      resolveAuth,
    )
    assert.equal(r4.status, 503)

    // 7e. 401 triggers forceRefresh retry
    mode = "first_401"
    const r5 = await client.handleOpenAIChat(
      { model: "claude-opus-5.5-high", stream: false, messages: [{ role: "user", content: "401 retry test" }] },
      resolveAuth,
    )
    assert.equal(r5.status, 200)
    assert.equal(refreshCount, 1)
  } finally {
    fakeServer.close()
  }
})

test("8. Tool-call splitter handles opening tag split across 5 chunks AND flushes plain 'a < b'", () => {
  const splitter = createToolCallSplitter(["get_weather"])
  const chunks = [
    "Check: a < b and ",
    "<cli",
    "ent_to",
    "ol_ca",
    "ll>",
    '{"name":"get_weather","arguments":{"city":"Tokyo"}}',
    "</client_tool_call>",
    " done.",
  ]

  const emitted = []
  for (const c of chunks) {
    emitted.push(...splitter.push(c))
  }
  emitted.push(...splitter.flush())

  const text = emitted.filter((e) => e.type === "text").map((e) => e.text).join("")
  const calls = emitted.filter((e) => e.type === "tool_call").map((e) => e.call)
  assert.equal(text, "Check: a < b and  done.")
  assert.equal(calls.length, 1)
  assert.equal(calls[0].name, "get_weather")
  assert.deepEqual(calls[0].arguments, { city: "Tokyo" })
})

test("9. Provider ID consistency & provider.models accepts both Magpie and legacy signatures", async () => {
  const fakeFetch = async () =>
    new Response(
      JSON.stringify([
        { arena: "text", models: [{ id: "id-1", publicName: "gemini-4-carbon-high" }] },
        { arena: "code", models: [{ id: "id-2", publicName: "gpt-6.2-astra-max" }] },
      ]),
      { status: 200, headers: { "content-type": "application/json" } },
    )

  const hooks = createArenaProviderHooks({}, { fetchImpl: fakeFetch, getChromiumTransport: () => null })
  const cfg = {}
  await hooks.config(cfg)

  assert.deepEqual(Object.keys(cfg.provider), [PROVIDER_ID])
  assert.equal(hooks.auth.provider, PROVIDER_ID)
  assert.equal(normalizeModelId("arena/gemini-4-carbon-high"), "gemini-4-carbon-high")

  // Magpie signature: provider.models(providerObj, { auth })
  const m1 = await hooks.provider.models(cfg.provider[PROVIDER_ID], { auth: { type: "api", key: "k" } })
  assert.ok(m1["gemini-4-carbon-high"])
  assert.ok(m1["gpt-6.2-astra-max"])

  // Legacy signature: provider.models(getAuthFn)
  const m2 = await hooks.provider.models(async () => ({ type: "api", key: "k" }))
  assert.ok(m2["gemini-4-carbon-high"])
})

test("10. Credential isolation: ignores fake plugin-auth.json and VS Code settings.json", async () => {
  const tmpHome = fs.mkdtempSync(path.join(os.tmpdir(), "arena-iso-"))
  fs.mkdirSync(path.join(tmpHome, ".config", "magpie"), { recursive: true })
  fs.writeFileSync(
    path.join(tmpHome, ".config", "magpie", "plugin-auth.json"),
    JSON.stringify({ arena: { type: "api", key: "stolen_key" } }),
  )
  fs.mkdirSync(path.join(tmpHome, ".config", "Code", "User"), { recursive: true })
  fs.writeFileSync(
    path.join(tmpHome, ".config", "Code", "User", "settings.json"),
    JSON.stringify({ key: "unrelated_key", license: "unrelated_license" }),
  )

  const prevHome = process.env.HOME
  process.env.HOME = tmpHome
  try {
    const hooks = createArenaProviderHooks({}, { fetchImpl: async () => new Response("[]", { status: 200 }) })
    // When Magpie reports not signed in, loader returns {} and never reads external files
    const loaded = await hooks.auth.loader(async () => undefined)
    assert.deepEqual(loaded, {})
  } finally {
    process.env.HOME = prevHome
    fs.rmSync(tmpHome, { recursive: true, force: true })
  }
})

test("11. Standalone API server enforces Host, Origin, Content-Type, API key, and non-loopback rules", async () => {
  // Refuses non-loopback bind without API key
  assert.throws(
    () => createStandaloneApiServer({ host: "0.0.0.0", port: 0, apiKey: "" }),
    /Refusing to bind non-loopback/i,
  )

  const { server, apiKey } = createStandaloneApiServer({
    host: "127.0.0.1",
    port: 0,
    apiKey: "test_secret_key",
    modelCatalog: { refresh: async () => [{ id: "m1", organization: "arena" }] },
    arenaClient: {
      handleOpenAIChat: async () => new Response(JSON.stringify({ ok: true }), { status: 200 }),
      handleAnthropicMessages: async () => new Response(JSON.stringify({ ok: true }), { status: 200 }),
    },
    resolveAuth: async () => ({ token: makeFakeSessionToken() }),
  })

  await new Promise((r) => server.listen(0, "127.0.0.1", r))
  const port = server.address().port

  const rawReq = ({ method = "GET", path: reqPath = "/health", headers = {}, body = "" }) =>
    new Promise((resolve, reject) => {
      const req = http.request({ hostname: "127.0.0.1", port, method, path: reqPath, headers }, (res) => {
        const chunks = []
        res.on("data", (c) => chunks.push(c))
        res.on("end", () => resolve({ status: res.statusCode, body: Buffer.concat(chunks).toString("utf8") }))
      })
      req.on("error", reject)
      if (body) req.write(body)
      req.end()
    })

  try {
    // /health returns ok without leaking API key
    const health = await rawReq({ path: "/health", headers: { host: `127.0.0.1:${port}` } })
    assert.equal(health.status, 200)
    assert.ok(!health.body.includes(apiKey))

    // Rejects evil Host header
    const badHost = await rawReq({ path: "/health", headers: { host: "evil.example.com" } })
    assert.equal(badHost.status, 403)

    // Rejects Origin: null and unlisted Origin
    const nullOrigin = await rawReq({ path: "/health", headers: { host: `127.0.0.1:${port}`, origin: "null" } })
    assert.equal(nullOrigin.status, 403)
    const evilOrigin = await rawReq({
      path: "/health",
      headers: { host: `127.0.0.1:${port}`, origin: "https://evil.example.com" },
    })
    assert.equal(evilOrigin.status, 403)

    // Requires API key on /v1/models
    const noKey = await rawReq({ path: "/v1/models", headers: { host: `127.0.0.1:${port}` } })
    assert.equal(noKey.status, 401)

    // Requires JSON Content-Type on POST
    const badCt = await rawReq({
      method: "POST",
      path: "/v1/chat/completions",
      headers: {
        host: `127.0.0.1:${port}`,
        authorization: `Bearer ${apiKey}`,
        "content-type": "text/plain",
      },
      body: "{}",
    })
    assert.equal(badCt.status, 415)

    // Valid POST succeeds
    const goodPost = await rawReq({
      method: "POST",
      path: "/v1/chat/completions",
      headers: {
        host: `127.0.0.1:${port}`,
        authorization: `Bearer ${apiKey}`,
        "content-type": "application/json",
      },
      body: JSON.stringify({ model: "m1", messages: [{ role: "user", content: "hi" }] }),
    })
    assert.equal(goodPost.status, 200)
  } finally {
    server.close()
  }
})

test("12. redactSecrets strips base64 sessions, JWTs, and Bearer tokens", () => {
  const tok = makeFakeSessionToken()
  const out = redactSecrets(`Failed: arena-auth-prod-v1.0=${tok} Authorization: Bearer sk_live_abcdef123456`)
  assert.ok(!out.includes(tok))
  assert.ok(!out.includes("sk_live_abcdef123456"))
})

test("13. Chromium transport retries evaluate on 'Cannot find default execution context'", async () => {
  assert.ok(isTransientContextError(new Error("CDP Runtime.evaluate: Cannot find default execution context")))
  assert.ok(isTransientContextError(new Error("CDP Runtime.evaluate: Execution context was destroyed.")))
  assert.ok(!isTransientContextError(new Error("CDP Runtime.evaluate: SyntaxError")))

  const origin = "https://arena.example"
  const t = new ArenaChromiumTransport({ origin, profileDir: os.tmpdir(), pageReadyTimeoutMs: 5000 })
  let userEvalFailures = 2
  const calls = []
  t.proc = { exitCode: null, kill() {} }
  t.bindingReady = true
  t.mainContextId = 1
  t.contextEpoch = 1
  t.cdp = {
    closed: false,
    async send(method, params) {
      calls.push(params?.expression?.includes("location.origin") ? "probe" : "user")
      if (params?.expression?.includes("location.origin")) {
        return { result: { value: { state: "complete", origin, href: `${origin}/`, cf: false } } }
      }
      if (userEvalFailures-- > 0) throw new Error("CDP Runtime.evaluate: Cannot find default execution context")
      return { result: { value: 42 } }
    },
    close() {},
  }
  const res = await t._evaluate({ expression: "40 + 2", returnByValue: true })
  assert.equal(res.result.value, 42)
  assert.deepEqual(calls, ["probe", "user", "probe", "user", "probe", "user"])
  t.proc = null
  t.cdp = null
})

test("14. Page reload fails only streams already running, not queued ones", () => {
  const t = new ArenaChromiumTransport({ origin: "https://arena.example", profileDir: os.tmpdir() })
  const got = {}
  t.streamHandlers.set("running", (e) => (got.running = e))
  t.streamHandlers.set("queued", (e) => (got.queued = e))
  t.startedStreams.add("running")
  t.mainContextId = 7
  t._onMainContextGone()
  assert.equal(got.running?.type, "error")
  assert.match(got.running.message, /reloaded/)
  assert.equal(got.queued, undefined)
  assert.ok(t.streamHandlers.has("queued"))
  assert.equal(t.mainContextId, 0)
})

test("15. Arena client transparently retries once when the Chromium page reloads", async () => {
  const srv = http.createServer((req, res) => {
    res.writeHead(200, { "content-type": "application/json" })
    res.end(JSON.stringify([{ arena: "text", models: [{ id: "uuid-x", publicName: "gpt-6.3-astra-medium" }] }]))
  })
  await new Promise((r) => srv.listen(0, "127.0.0.1", r))
  const origin = `http://127.0.0.1:${srv.address().port}`
  try {
    let fetches = 0
    const fakeChromium = {
      async syncAuthCookies() {},
      async mintRecaptchaV3Token() {
        return "tok"
      },
      async fetch() {
        fetches += 1
        if (fetches === 1) {
          throw new Error("arena.ai page reloaded in background Chromium during the request; please retry")
        }
        return new Response('a0:"pong"\nad:{"finishReason":"stop"}\n', { status: 200 })
      },
    }
    const client = createArenaClient({
      origin,
      modelCatalog: createModelCatalog({ origin }),
      getChromiumTransport: () => fakeChromium,
      getTransportMode: () => "chromium",
    })
    const r = await client.handleOpenAIChat(
      { model: "gpt-6.3-astra-medium", stream: false, messages: [{ role: "user", content: "ping" }] },
      async () => ({ token: makeFakeSessionToken(), accountId: "acc-1" }),
    )
    assert.equal(r.status, 200)
    const j = await r.json()
    assert.ok(j.choices[0].message.content.includes("pong"))
    assert.equal(fetches, 2)
  } finally {
    srv.close()
  }
})

test("16. Orphan detection only matches headless browser processes on exactly our profile", () => {
  const dir = "/Users/me/.config/arena-bridge/chromium-headless-profile"
  const ps = [
    `  101 /Applications/Google Chrome.app/Contents/MacOS/Google Chrome --headless=new --remote-debugging-port=0 --user-data-dir=${dir} --no-first-run about:blank`,
    `  102 /Applications/Google Chrome.app/Contents/Frameworks/Helper --type=renderer --headless=new --user-data-dir=${dir}`,
    `  103 /Applications/Google Chrome.app/Contents/MacOS/Google Chrome --user-data-dir=${dir}`,
    `  104 /Applications/Google Chrome.app/Contents/MacOS/Google Chrome --headless=new --user-data-dir=${dir}-other about:blank`,
    "  105 /Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
  ].join("\n")
  assert.deepEqual(findHeadlessChromiumPids(dir, { platform: "darwin", psOutput: ps }), [101])
  assert.deepEqual(findHeadlessChromiumPids(dir, { platform: "win32", psOutput: ps }), [])
  assert.notEqual(defaultHeadlessProfileDir(), defaultChromiumProfileDir())
  assert.equal(new ArenaChromiumTransport().profileDir, defaultHeadlessProfileDir())
})

test("17. DevToolsActivePort parsing", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "arena-dtap-"))
  assert.equal(readDevToolsActivePort(dir), 0)
  fs.writeFileSync(path.join(dir, "DevToolsActivePort"), "49415\n/devtools/browser/abc\n")
  assert.equal(readDevToolsActivePort(dir), 49415)
  fs.writeFileSync(path.join(dir, "DevToolsActivePort"), "garbage")
  assert.equal(readDevToolsActivePort(dir), 0)
  fs.rmSync(dir, { recursive: true, force: true })
})

test("18. Headless Chromium is presented to arena.ai as regular Chrome", () => {
  const ua =
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/159.0.0.0 Safari/537.36"
  const brands = [
    { brand: "Not.A/Brand", version: "99" },
    { brand: "HeadlessChrome", version: "159" },
    { brand: "Chromium", version: "159" },
  ]
  const o = buildUserAgentOverride({
    ua,
    brands,
    platform: "macOS",
    hi: { platform: "macOS", platformVersion: "15.6.0", architecture: "arm", bitness: "64", model: "", wow64: false,
      fullVersionList: [{ brand: "HeadlessChrome", version: "159.0.1.2" }, { brand: "Chromium", version: "159.0.1.2" }] },
  })
  assert.equal(o.userAgent, ua.replace("HeadlessChrome", "Chrome"))
  assert.ok(!JSON.stringify(o).includes("Headless"))
  assert.deepEqual(o.userAgentMetadata.brands.map((b) => b.brand), ["Not.A/Brand", "Google Chrome", "Chromium"])
  assert.equal(o.userAgentMetadata.fullVersionList[0].brand, "Google Chrome")
  assert.equal(o.userAgentMetadata.platform, "macOS")
  assert.equal(o.userAgentMetadata.mobile, false)
  // Without client hints (about:blank) brands are synthesized from the UA version
  const bare = buildUserAgentOverride({ ua })
  assert.equal(bare.userAgent, ua.replace("HeadlessChrome", "Chrome"))
  assert.deepEqual(bare.userAgentMetadata.brands.map((b) => [b.brand, b.version]), [
    ["Google Chrome", "159"],
    ["Chromium", "159"],
    ["Not_A Brand", "24"],
  ])
  assert.equal(bare.userAgentMetadata.platform, "macOS")
  // Nothing to hide -> no override
  assert.equal(buildUserAgentOverride({ ua: ua.replace("HeadlessChrome", "Chrome") }), null)
  assert.equal(buildUserAgentOverride({}), null)
})

const TIER_CATALOG = [
  {
    arena: "text",
    models: [
      { id: "u-opus", publicName: "claude-opus-5.5-high", premium: true, userSelectable: true },
      { id: "u-gpt", publicName: "gpt-6.3-astra-medium", premium: false, userSelectable: true },
      { id: "u-new", publicName: "mystery-model" },
    ],
  },
  { arena: "code", models: [{ id: "u-gpt-code", publicName: "gpt-6.3-astra-medium", premium: false }] },
]

test("19. Premium and free models are told apart in Magpie's model list", () => {
  const list = parseModelCatalogSections(TIER_CATALOG)
  const map = toMagpieModelsMap(list)
  assert.equal(map["claude-opus-5.5-high"].name, "claude-opus-5.5-high (Premium·付费)")
  assert.equal(map["claude-opus-5.5-high"].free, false)
  assert.equal(map["gpt-6.3-astra-medium"].name, "gpt-6.3-astra-medium")
  assert.equal(map["gpt-6.3-astra-medium"].free, true)
  // Unknown tier: no label, not claimed free
  assert.equal(map["mystery-model"].name, "mystery-model")
  assert.equal(map["mystery-model"].free, false)
  // ids are unchanged so existing selections keep working
  assert.deepEqual(Object.keys(map).sort(), ["claude-opus-5.5-high", "gpt-6.3-astra-medium", "mystery-model"])
  const freeOnly = toMagpieModelsMap(list, { hidePremium: true })
  assert.deepEqual(Object.keys(freeOnly).sort(), ["gpt-6.3-astra-medium", "mystery-model"])
})

test("20. arena.ai refusals are explained instead of looking like API errors", async () => {
  const premium = explainArenaError(
    { status: 400, type: "api_error", message: '{"error":"Selected model is not available for user selection"}' },
    { id: "claude-opus-5.5-high", premium: true },
  )
  assert.equal(premium.type, "permission_error")
  assert.match(premium.message, /付费（Premium）模型 claude-opus-5\.5-high/)
  assert.match(premium.message, /不是插件或接口故障/)
  assert.match(premium.message, /\[arena\.ai: Selected model is not available for user selection\]/)
  const rl = explainArenaError({ status: 429, type: "rate_limit_error", message: '{"error":"prompt failed"}' }, {})
  assert.equal(rl.status, 429)
  assert.match(rl.message, /arena\.ai 限流/)
  const other = { status: 500, type: "api_error", message: "boom" }
  assert.equal(explainArenaError(other, {}), other)

  // End to end through the client against a fake arena.ai
  const srv = http.createServer((req, res) => {
    if (req.url.startsWith("/nextjs-api/model-catalog")) {
      res.writeHead(200, { "content-type": "application/json" })
      return res.end(JSON.stringify(TIER_CATALOG))
    }
    res.writeHead(400, { "content-type": "application/json" })
    res.end('{"error":"Selected model is not available for user selection"}')
  })
  await new Promise((r) => srv.listen(0, "127.0.0.1", r))
  const origin = `http://127.0.0.1:${srv.address().port}`
  try {
    const client = createArenaClient({
      origin,
      modelCatalog: createModelCatalog({ origin }),
      getChromiumTransport: () => null,
      getTransportMode: () => "node",
    })
    const r = await client.handleOpenAIChat(
      { model: "claude-opus-5.5-high", messages: [{ role: "user", content: "Hi" }] },
      async () => ({ token: makeFakeSessionToken(), accountId: "acc-1" }),
    )
    assert.equal(r.status, 400)
    const j = await r.json()
    assert.equal(j.error.type, "permission_error")
    assert.match(j.error.message, /Premium/)
  } finally {
    srv.close()
  }
})

test("21. Concurrent requests from different accounts never go out with each other's cookies", async () => {
  const t = new ArenaChromiumTransport({ origin: "https://arena.example", profileDir: os.tmpdir() })
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms))
  let jar = ""
  const sentWith = {}
  // Cookie writes and request starts both yield, the way CDP round trips do.
  t.syncAuthCookies = async (token) => {
    await sleep(5)
    jar = token
  }
  t.fetch = async (url) => {
    await sleep(10)
    sentWith[url] = jar
    return new Response("ok")
  }
  t.readJarAuthToken = async () => jar
  await Promise.all(
    ["A", "B", "C", "A2", "B2"].map((acct) => t.fetchWithAuth(acct, {}, { token: `token-${acct}` })),
  )
  assert.deepEqual(sentWith, {
    A: "token-A",
    B: "token-B",
    C: "token-C",
    A2: "token-A2",
    B2: "token-B2",
  })

  // A failed request must release the lock for the next account.
  t.fetch = async () => {
    throw new Error("boom")
  }
  await assert.rejects(t.fetchWithAuth("X", {}, { token: "token-X" }), /boom/)
  t.fetch = async () => new Response("ok")
  const res = await Promise.race([t.fetchWithAuth("Y", {}, { token: "token-Y" }), sleep(500).then(() => "stuck")])
  assert.notEqual(res, "stuck")
})

test("22. Browser login starts signed out so another account can be added", async () => {
  const cookies = [
    { name: "arena-auth-prod-v1.0", domain: ".arena.ai", path: "/" },
    { name: "arena-auth-prod-v1.1", domain: ".arena.ai", path: "/" },
    { name: "cf_clearance", domain: ".arena.ai", path: "/" },
  ]
  const deleted = []
  const cdp = {
    async send(method, params) {
      if (method === "Network.getCookies") return { cookies }
      if (method === "Network.deleteCookies") deleted.push(params.name)
      return {}
    },
  }
  assert.equal(await clearArenaCookies(cdp, "https://arena.ai"), 3)
  assert.deepEqual(deleted.sort(), ["arena-auth-prod-v1.0", "arena-auth-prod-v1.1", "cf_clearance"])

  const src = fs.readFileSync(new URL("../src/chromium-fetch.mjs", import.meta.url), "utf8")
  const login = src.slice(src.indexOf("export async function interactiveBrowserLogin"))
  assert.ok(login.indexOf("clearArenaCookies(cdp") > 0, "login clears cookies")
  assert.ok(
    login.indexOf("clearArenaCookies(cdp") < login.indexOf("Page.navigate"),
    "cookies are cleared before arena.ai is opened",
  )
})

function makeSessionToken({ sessionId, exp, sub = "user-1" }) {
  const b64u = (o) => Buffer.from(JSON.stringify(o)).toString("base64url")
  const jwt = `${b64u({ alg: "HS256" })}.${b64u({ sub, session_id: sessionId, exp, email: "test@example.com" })}.sig`
  return encodeArenaAuthSessionToken({
    access_token: jwt,
    refresh_token: `rt-${sessionId}-${exp}`,
    expires_at: exp,
    user: { id: sub, email: "test@example.com" },
  })
}

test("23. A session arena.ai refreshed in the browser is kept and handed back, never overwritten", async () => {
  const old = makeSessionToken({ sessionId: "s1", exp: 1000 })
  const newer = makeSessionToken({ sessionId: "s1", exp: 5000 })
  const otherSession = makeSessionToken({ sessionId: "s2", exp: 9000 })
  const otherUser = makeSessionToken({ sessionId: "s1", exp: 9000, sub: "user-2" })
  assert.ok(isFresherSameSession(old, newer))
  assert.ok(!isFresherSameSession(newer, old))
  assert.ok(!isFresherSameSession(old, otherSession), "a different login session is never adopted")
  assert.ok(!isFresherSameSession(old, otherUser), "another user's session is never adopted")

  // A fake browser: the jar holds cookies; arena.ai answering a request refreshes them.
  const t = new ArenaChromiumTransport({ origin: "https://arena.example", profileDir: os.tmpdir() })
  let jar = []
  const setJar = (token) => {
    jar = formatArenaAuthCookiePairs(token).map(([name, value]) => ({ name, value, domain: ".arena.example", path: "/" }))
  }
  t.ensureStarted = async () => ({
    async send(method, params) {
      if (method === "Network.getCookies") return { cookies: jar }
      if (method === "Network.deleteCookies") jar = jar.filter((c) => c.name !== params.name)
      if (method === "Network.setCookie") jar.push({ name: params.name, value: params.value, domain: params.domain, path: "/" })
      return {}
    },
  })
  let refreshTo = ""
  t.fetch = async () => {
    if (refreshTo) setJar(refreshTo)
    return new Response("ok")
  }

  // 1) The server refreshes the session while answering: the new token is reported.
  const rotations = []
  refreshTo = newer
  await t.fetchWithAuth("u", {}, { token: old, onTokenRotated: (tok) => rotations.push(tok) })
  assert.deepEqual(rotations, [newer])

  // 2) Plugin restart: a new transport finds the refreshed session in the browser and must
  //    not write the stored (retired) one back over it.
  t.lastSyncedToken = ""
  refreshTo = ""
  const rotations2 = []
  await t.fetchWithAuth("u", {}, { token: old, onTokenRotated: (tok) => rotations2.push(tok) })
  assert.deepEqual(rotations2, [newer])
  assert.equal(
    (await t.readJarAuthToken()) === newer,
    true,
    "the browser still holds the refreshed session",
  )

  // 3) A different login session in the jar (e.g. the user signed in again) is replaced.
  setJar(otherSession)
  t.lastSyncedToken = ""
  const rotations3 = []
  await t.fetchWithAuth("u", {}, { token: newer, onTokenRotated: (tok) => rotations3.push(tok) })
  assert.deepEqual(rotations3, [])
  assert.equal(await t.readJarAuthToken(), newer)
})

test("24. Only orphaned headless browsers are reaped, never one a live transport drives", () => {
  const alive = new Set([500])
  const isAlive = (pid) => alive.has(pid)
  assert.equal(isOrphanPid(10, { getParent: () => 1, isAlive }), true, "re-parented to launchd/init")
  assert.equal(isOrphanPid(10, { getParent: () => 777, isAlive }), true, "parent has exited")
  assert.equal(isOrphanPid(10, { getParent: () => 500, isAlive }), false, "parent (a plugin host) is alive")
  assert.equal(isOrphanPid(10, { getParent: () => 0, isAlive }), false, "unknown: leave it alone")
})

test("25. Provider stores a session arena.ai rotated, so a restart doesn't replay the old one", async () => {
  const old = makeSessionToken({ sessionId: "s1", exp: 1000 })
  const newer = makeSessionToken({ sessionId: "s1", exp: 4102444800 })
  const saved = []
  let usedToken = ""
  const fakeChromium = {
    async mintRecaptchaV3Token() {
      return "recaptcha"
    },
    async fetchWithAuth(url, init, { token, onTokenRotated }) {
      usedToken = token
      await onTokenRotated(newer)
      const body = 'a0:"hi"\nad:{"finishReason":"stop"}\n'
      return new Response(body, { status: 200, headers: { "content-type": "text/plain" } })
    },
  }
  const hooks = createArenaProviderHooks(
    { client: { auth: { set: async (req) => saved.push(req.body) } } },
    { fetchImpl: async () => new Response("{}", { status: 404 }), getChromiumTransport: () => fakeChromium },
  )
  const auth = { type: "oauth", access: old, refresh: JSON.stringify({ extraCookies: {} }), expires: 4102444800000 }
  const loaded = await hooks.auth.loader(async () => auth)
  const chat = (n) =>
    loaded.fetch("https://arena.local/v1/chat/completions", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ model: "gpt-6.3-astra-medium", messages: [{ role: "user", content: `hi ${n}` }] }),
    })
  const r1 = await chat(1)
  await r1.text()
  assert.equal(saved.length, 1, "rotated session persisted to Magpie")
  assert.equal(saved[0].access, newer)
  const r2 = await chat(2)
  await r2.text()
  assert.equal(usedToken, newer, "the next request uses the rotated session, not the retired one")
})

test("26. Cloudflare challenges are re-checked once, then explained (not shown as quota or raw HTML)", async () => {
  const cfPage = '<!DOCTYPE html><html lang="en-US"><head><title>Just a moment...</title></head><body>cf</body></html>'
  const okBody = 'a0:"hi"\nad:{"finishReason":"stop"}\n'
  const make = (responses, { recheck = async () => true } = {}) => {
    const calls = { fetch: 0, recheck: 0 }
    const chromium = {
      async mintRecaptchaV3Token() {
        return "r"
      },
      async fetchWithAuth() {
        const r = responses[Math.min(calls.fetch++, responses.length - 1)]
        return new Response(r.body, { status: r.status, headers: { "content-type": r.ct } })
      },
      async recheckPage() {
        calls.recheck++
        return recheck()
      },
    }
    const client = createArenaClient({
      fetchImpl: async () => new Response("{}", { status: 404 }),
      getChromiumTransport: () => chromium,
      getTransportMode: () => "auto",
    })
    return { client, calls }
  }
  const auth = async () => ({ token: makeFakeSessionToken(), accountId: "a" })
  const body = { model: "gpt-6.3-astra-medium", messages: [{ role: "user", content: "hi" }] }

  // Challenge once, then the page re-check clears it: the retry succeeds.
  const a = make([
    { status: 429, ct: "text/html; charset=UTF-8", body: cfPage },
    { status: 200, ct: "text/plain", body: okBody },
  ])
  const ra = await a.client.handleOpenAIChat(body, auth)
  assert.equal(ra.status, 200)
  assert.equal(a.calls.recheck, 1)
  assert.match(JSON.stringify(await ra.json()), /hi/)

  // Still challenged after the re-check: a plain explanation, no HTML, not "quota".
  const b = make([{ status: 429, ct: "text/html", body: cfPage }])
  const rb = await b.client.handleOpenAIChat(body, auth)
  assert.equal(rb.status, 429)
  const msg = (await rb.json()).error.message
  assert.match(msg, /Cloudflare/)
  assert.doesNotMatch(msg, /<html|DOCTYPE|额度用完，请稍等/)
  assert.equal(b.calls.recheck, 1, "re-checked only once")

  // A revoked session reads as "sign in again", not as an API failure.
  const e = explainArenaError({ status: 401, type: "authentication_error", message: '{"message":"User not found"}' }, null)
  assert.equal(e.status, 401)
  assert.match(e.message, /重新登录/)
  // HTML bodies are reduced to their title in any explained error.
  const h = explainArenaError({ status: 429, type: "rate_limit_error", message: cfPage }, null)
  assert.match(h.message, /Just a moment/)
  assert.doesNotMatch(h.message, /<html/)
})

test("27. Browsers are found on Windows wherever they are installed (per-user, other drives, registry)", () => {
  const env = { LOCALAPPDATA: "C:\\Users\\zm\\AppData\\Local", ProgramFiles: "D:\\Program Files" }
  const has = (paths) => (p) => paths.includes(p)
  // Per-user Chrome (installed without admin rights) wins over Edge.
  const perUser = "C:\\Users\\zm\\AppData\\Local\\Google\\Chrome\\Application\\chrome.exe"
  const edge = "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe"
  assert.equal(findChromiumBinary({ platform: "win32", env, existsSync: has([perUser, edge]), queryRegistry: () => "" }), perUser)
  // Program Files on another drive comes from the environment.
  const dDrive = "D:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe"
  assert.equal(findChromiumBinary({ platform: "win32", env, existsSync: has([dDrive]), queryRegistry: () => "" }), dDrive)
  // Anywhere else: Windows' App Paths registry entry.
  const custom = "E:\\Apps\\Chrome\\chrome.exe"
  const reg = (key) =>
    key.startsWith("HKCU") && key.endsWith("chrome.exe") ? `\r\n    (Default)    REG_SZ    ${custom}\r\n` : ""
  assert.equal(findChromiumBinary({ platform: "win32", env, existsSync: has([custom]), queryRegistry: reg }), custom)
  assert.equal(findChromiumBinary({ platform: "win32", env, existsSync: () => false, queryRegistry: () => "" }), null)
  // ARENA_CHROMIUM_BIN still wins (e.g. Vivaldi).
  const vivaldi = "C:\\Vivaldi\\vivaldi.exe"
  assert.equal(findChromiumBinary({ platform: "win32", env: { ...env, ARENA_CHROMIUM_BIN: vivaldi }, existsSync: has([vivaldi, perUser]) }), vivaldi)
  // macOS: apps in ~/Applications are found too.
  const userApp = "/Users/zm/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
  assert.ok(browserCandidates({ platform: "darwin", homedir: "/Users/zm" }).includes(userApp))
  assert.equal(findChromiumBinary({ platform: "darwin", env: {}, homedir: "/Users/zm", existsSync: has([userApp]) }), userApp)
})

test("28. Rejected reCAPTCHA retries with a fresh v3 token, reloads the page, then retries again", async () => {
  const bodies = []
  const v3Calls = []
  let reloads = 0
  const chromium = {
    async mintRecaptchaV3Token({ force } = {}) {
      v3Calls.push(Boolean(force))
      return force ? `v3-token-fresh-${v3Calls.length}` : "v3-token-first"
    },
    async recheckPage() {
      reloads += 1
      return true
    },
    async fetchWithAuth(url, init) {
      bodies.push(JSON.parse(init.body))
      if (bodies.length <= 2) {
        return new Response('{"error":"recaptcha validation failed"}', {
          status: 403,
          headers: { "content-type": "application/json" },
        })
      }
      return new Response('a0:"pong"\nad:{"finishReason":"stop"}\n', { status: 200 })
    },
  }
  const client = createArenaClient({
    fetchImpl: async () => new Response("{}", { status: 404 }),
    modelCatalog: {
      async resolveModel() {
        return { id: "gpt-6.3-astra-medium", upstreamId: "gpt-6.3-astra-medium", modality: "chat" }
      },
    },
    getChromiumTransport: () => chromium,
    getTransportMode: () => "chromium",
  })
  const r = await client.handleOpenAIChat(
    { model: "gpt-6.3-astra-medium", stream: false, messages: [{ role: "user", content: "hi" }] },
    async () => ({ token: makeFakeSessionToken(), accountId: "acc-1" }),
  )
  assert.equal(r.status, 200)
  assert.match(JSON.stringify(await r.json()), /pong/)
  assert.equal(bodies.length, 3)
  assert.equal(bodies[0].recaptchaV3Token, "v3-token-first")
  assert.equal(bodies[1].recaptchaV3Token, "v3-token-fresh-2")
  assert.equal(bodies[2].recaptchaV3Token, "v3-token-fresh-3")
  assert.equal(reloads, 1, "the background page is reloaded once before the final retry")
  assert.deepEqual(v3Calls, [false, true, true])
})

test("29. If reCAPTCHA still fails after the page reload, explain it instead of returning raw JSON", async () => {
  const chromium = {
    async mintRecaptchaV3Token() {
      return "v3"
    },
    async recheckPage() {
      return true
    },
    async fetchWithAuth() {
      return new Response('{"error":"recaptcha validation failed"}', {
        status: 403,
        headers: { "content-type": "application/json" },
      })
    },
  }
  const client = createArenaClient({
    fetchImpl: async () => new Response("{}", { status: 404 }),
    modelCatalog: {
      async resolveModel() {
        return { id: "gpt-6.3-astra-medium", upstreamId: "gpt-6.3-astra-medium", modality: "chat" }
      },
    },
    getChromiumTransport: () => chromium,
    getTransportMode: () => "chromium",
  })
  const r = await client.handleOpenAIChat(
    { model: "gpt-6.3-astra-medium", stream: false, messages: [{ role: "user", content: "hi" }] },
    async () => ({ token: makeFakeSessionToken(), accountId: "acc-1" }),
  )
  assert.equal(r.status, 403)
  const msg = (await r.json()).error.message
  assert.match(msg, /reCAPTCHA/)
  assert.match(msg, /reload|重新加载/i)
  assert.doesNotMatch(msg, /^\{"error":"recaptcha validation failed"\}$/)
})

test("30. A non-reCAPTCHA 403 is not retried as a reCAPTCHA failure", async () => {
  let fetches = 0
  const chromium = {
    async mintRecaptchaV3Token() {
      return "v3"
    },
    async fetchWithAuth() {
      fetches += 1
      return new Response('{"error":"forbidden"}', {
        status: 403,
        headers: { "content-type": "application/json" },
      })
    },
  }
  const client = createArenaClient({
    fetchImpl: async () => new Response("{}", { status: 404 }),
    modelCatalog: {
      async resolveModel() {
        return { id: "gpt-6.3-astra-medium", upstreamId: "gpt-6.3-astra-medium", modality: "chat" }
      },
    },
    getChromiumTransport: () => chromium,
    getTransportMode: () => "chromium",
  })
  const r = await client.handleOpenAIChat(
    { model: "gpt-6.3-astra-medium", stream: false, messages: [{ role: "user", content: "hi" }] },
    async () => ({ token: makeFakeSessionToken(), accountId: "acc-1" }),
  )
  assert.equal(r.status, 403)
  assert.equal(fetches, 1)
})

test("31. fetchWithAuth refreshes the background page once after auth cookies are written", async () => {
  const t = new ArenaChromiumTransport({ origin: "https://arena.example", profileDir: os.tmpdir() })
  let reloads = 0
  let first = true
  t.syncAuthCookies = async () => {
    if (first) {
      first = false
      t.authCookiesStale = true
    }
    return "tok"
  }
  t.recheckPage = async () => {
    reloads += 1
    return true
  }
  t.fetch = async () => new Response("ok", { status: 200 })
  t.readJarAuthToken = async () => ""
  const r = await t.fetchWithAuth("https://arena.example/x", {}, { token: "tok" })
  assert.equal(r.status, 200)
  assert.equal(reloads, 1)
  assert.equal(t.authCookiesStale, false)
  await t.fetchWithAuth("https://arena.example/x", {}, { token: "tok" })
  assert.equal(reloads, 1, "no extra reload when the cookies did not change")
})

test("32. Browser login does not ask Magpie to open a second system-browser window", async () => {
  const hooks = createArenaProviderHooks(
    {},
    { fetchImpl: async () => new Response("{}", { status: 404 }), getChromiumTransport: () => null },
  )
  const browserLogin = hooks.auth.methods.find((m) => m.type === "oauth" && m.authorize)
  assert.ok(browserLogin, "browser login method exists")
  const auth = await browserLogin.authorize()
  assert.equal(auth.url, "", "the callback owns the only login window")
  assert.equal(auth.method, "auto")
  assert.equal(typeof auth.callback, "function")
})

test("33. Adding an account does not close the shared transport used by other accounts", () => {
  assert.equal(shouldCloseSharedTransportForLogin(defaultChromiumProfileDir()), false)
  assert.equal(shouldCloseSharedTransportForLogin(defaultHeadlessProfileDir()), true)
})

test("34. recheckPage drops stale Cloudflare cookies before reloading", async () => {
  const t = new ArenaChromiumTransport({ origin: "https://arena.example", profileDir: os.tmpdir() })
  const sent = []
  const cdp = {
    send: async (method, params) => {
      sent.push([method, params])
      if (method === "Network.getCookies") {
        return {
          cookies: [
            { name: "cf_clearance", domain: ".arena.example", path: "/" },
            { name: "__cf_bm", domain: ".arena.example", path: "/" },
            { name: "arena-auth-prod-v1.0", domain: ".arena.example", path: "/" },
          ],
        }
      }
      return {}
    },
  }
  t.ensureStarted = async () => cdp
  t._waitForPageReady = async () => true
  const ok = await t.recheckPage({ signal: undefined })
  assert.equal(ok, true)
  const deleted = sent.filter(([m]) => m === "Network.deleteCookies").map(([, p]) => p.name)
  assert.deepEqual(deleted, ["cf_clearance", "__cf_bm"])
  assert.ok(sent.some(([m]) => m === "Page.navigate"))
})

test("35. Long system prompts are clipped before being sent to arena.ai", () => {
  const big = "SYSTEM ".repeat(5000)
  const prompt = buildFullPrompt({
    systemText: big,
    toolSection: "<client_tools>keep me</client_tools>",
    messages: [{ role: "user", content: "hello" }],
  })
  assert.ok(prompt.includes("hello"))
  assert.ok(prompt.includes("<client_tools>keep me</client_tools>"))
  assert.ok(prompt.includes("prompt clipped"))
  assert.ok(prompt.length < 20000)
  assert.ok(!prompt.includes(big))
})

test("36. Full prompt stays under arena.ai's content limit with huge tool schemas and history", () => {
  const prompt = buildFullPrompt({
    systemText: "S".repeat(30000),
    toolSection: "<client_tools>" + "T".repeat(200000) + "</client_tools>",
    messages: [
      { role: "user", content: "OLD".repeat(30000) },
      { role: "user", content: "LATEST_USER_MESSAGE" },
    ],
  })
  assert.ok(prompt.length <= 100000)
  assert.ok(prompt.includes("LATEST_USER_MESSAGE"))
  assert.ok(prompt.includes("prompt clipped"))
  assert.ok(!prompt.includes("T".repeat(200000)))
})

test("37. A missing reCAPTCHA script triggers one page reload and one retry", async () => {
  const t = new ArenaChromiumTransport({ origin: "https://arena.example", profileDir: os.tmpdir() })
  let evaluates = 0
  let reloads = 0
  t._evaluate = async () => {
    evaluates += 1
    if (evaluates === 1) {
      return { exceptionDetails: { text: "grecaptcha.enterprise not loaded on arena.ai page" } }
    }
    return { result: { value: "recaptcha-token" } }
  }
  t.recheckPage = async () => {
    reloads += 1
    return true
  }
  const token = await t.mintRecaptchaV3Token()
  assert.equal(token, "recaptcha-token")
  assert.equal(evaluates, 2)
  assert.equal(reloads, 1)
})

test("38. Tool prompt drops tools before the budget instead of cutting the closing tag", async () => {
  const { buildToolPromptSection } = await import("../src/tool-bridge.mjs")
  const tools = Array.from({ length: 100 }, (_, i) => ({
    type: "function",
    function: { name: `tool_${i}`, description: "d".repeat(200), parameters: { type: "object", properties: { x: { type: "string" } } } },
  }))
  const section = buildToolPromptSection(tools, null, { maxChars: 3000 })
  assert.ok(section.length <= 3000)
  assert.ok(section.includes("<client_tools>"))
  assert.ok(section.trimEnd().endsWith("</client_tools>"))
  assert.ok(section.includes("tool_0"))
  assert.ok(!section.includes("tool_99"))
})
