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
  isTruncatedArenaAuthToken,
  normalizeArenaAuthInput,
  redactSecrets,
} from "../src/arena-auth.mjs"
import { createArenaClient } from "../src/arena-client.mjs"
import {
  ArenaChromiumTransport,
  buildUserAgentOverride,
  defaultChromiumProfileDir,
  defaultHeadlessProfileDir,
  findHeadlessChromiumPids,
  isTransientContextError,
  readDevToolsActivePort,
} from "../src/chromium-fetch.mjs"
import { createModelCatalog, normalizeModelId, parseModelCatalogSections, toMagpieModelsMap } from "../src/arena-models.mjs"
import { createArenaProviderHooks, PROVIDER_ID, resolveBackgroundProfile } from "../src/provider.mjs"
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

test("21. Cookie paste formats: DevTools table rows and spaced '=' normalize to the same token", () => {
  const token = makeLongSessionToken()
  const pairs = formatArenaAuthCookiePairs(token)
  const table = pairs.map(([k, v]) => `${k}\t${v}`).join("\n")
  const spaced = pairs.map(([k, v]) => `${k} = ${v}`).join("; ")
  assert.equal(normalizeArenaAuthInput(table).token, token)
  assert.equal(normalizeArenaAuthInput(spaced).token, token)
})

test("22. Auto transport falls back to direct HTTP when the background Chromium fails", async () => {
  const token = makeFakeSessionToken()
  let directCalls = 0
  let chromiumCalls = 0
  let directBody = null
  const fakeFetch = async (_url, init) => {
    directCalls += 1
    directBody = JSON.parse(init.body)
    return new Response('a0:"fallback ok"\nad:{"finishReason":"stop"}\n', {
      status: 200,
      headers: { "content-type": "text/plain" },
    })
  }
  const fakeChromium = {
    async syncAuthCookies() {},
    async mintRecaptchaV3Token() {
      return "tok"
    },
    async fetch() {
      chromiumCalls += 1
      throw new Error("arena.ai did not finish loading ... Cloudflare challenge")
    },
  }
  const client = createArenaClient({
    origin: "https://arena.local",
    modelCatalog: { resolveModel: async (m) => ({ id: m, upstreamId: m, modality: "chat" }) },
    fetchImpl: fakeFetch,
    getChromiumTransport: () => fakeChromium,
    getTransportMode: () => "auto",
  })
  const resp = await client.handleOpenAIChat(
    { model: "claude-opus-5.5-high", stream: false, messages: [{ role: "user", content: "hi" }] },
    async () => ({ token, accountId: "acc" }),
  )
  assert.equal(resp.status, 200)
  assert.equal(chromiumCalls, 1)
  assert.equal(directCalls, 1)
  assert.equal(directBody.recaptchaV3Token, "tok")
  const j = await resp.json()
  assert.equal(j.choices[0].message.content, "fallback ok")
})

test("23. Expired cookie-only session yields an actionable JSON 401 (not an uncaught throw)", async () => {
  const expiredToken = makeFakeSessionToken({ expires_at: 1000 })
  const hooks = createArenaProviderHooks(
    {},
    { fetchImpl: async () => new Response("[]", { status: 200 }), getChromiumTransport: () => null },
  )
  const loader = await hooks.auth.loader(async () => ({
    type: "api",
    key: `arena-auth-prod-v1=${expiredToken}`,
  }))
  const resp = await loader.fetch("https://arena.local/v1/chat/completions", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ model: "m", messages: [{ role: "user", content: "hi" }] }),
  })
  assert.equal(resp.status, 401)
  const body = await resp.json()
  assert.match(body.error.message, /expired/i)
  assert.match(body.error.message, /cookie/i)
})

test("24. ARENA_SUPABASE_ANON_KEY enables refresh_token renewal for cookie-only sessions", async () => {
  const jwtPayload = (p) =>
    `eyJhbGciOiJIUzI1NiJ9.${Buffer.from(JSON.stringify(p)).toString("base64url")}.sig`
  const expiredSession = makeFakeSessionToken({
    expires_at: 1000,
    refresh_token: "rt_fake_12345",
    access_token: jwtPayload({
      sub: "u1",
      email: "test@example.com",
      exp: 4102444800,
      iss: "https://proj.supabase.co/auth/v1",
    }),
  })
  const seenCookies = []
  const fakeFetch = async (url, init = {}) => {
    const u = String(url)
    if (u.includes("/token?grant_type=refresh_token")) {
      return new Response(
        JSON.stringify({
          access_token: "new-access",
          refresh_token: "new-refresh",
          expires_in: 3600,
          expires_at: 4102444800,
          token_type: "bearer",
        }),
        { status: 200, headers: { "content-type": "application/json" } },
      )
    }
    if (u.includes("/model-catalog")) {
      return new Response(JSON.stringify([{ arena: "text", models: [{ id: "m1", publicName: "m" }] }]), {
        status: 200,
        headers: { "content-type": "application/json" },
      })
    }
    if (u.includes("/stream/")) {
      seenCookies.push(String(init.headers?.Cookie || init.headers?.cookie || ""))
      return new Response('a0:"ok"\nad:{"finishReason":"stop"}\n', {
        status: 200,
        headers: { "content-type": "text/plain" },
      })
    }
    return new Response("[]", { status: 200, headers: { "content-type": "application/json" } })
  }
  const prev = process.env.ARENA_SUPABASE_ANON_KEY
  process.env.ARENA_SUPABASE_ANON_KEY = "anon-key"
  try {
    const hooks = createArenaProviderHooks(
      {},
      { fetchImpl: fakeFetch, getChromiumTransport: () => null },
    )
    const loader = await hooks.auth.loader(async () => ({
      type: "api",
      key: `arena-auth-prod-v1=${expiredSession}`,
    }))
    const resp = await loader.fetch("https://arena.local/v1/chat/completions", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ model: "m", messages: [{ role: "user", content: "hi" }] }),
    })
    assert.equal(resp.status, 200)
    assert.ok(seenCookies.length >= 1)
    assert.ok(seenCookies[0].includes("new-access") || seenCookies[0].includes("base64-"))
    assert.ok(!seenCookies[0].includes(expiredSession))
  } finally {
    if (prev === undefined) delete process.env.ARENA_SUPABASE_ANON_KEY
    else process.env.ARENA_SUPABASE_ANON_KEY = prev
  }
})

test("25. Expired cookie session renews via arena.ai /api/me Set-Cookie (no anon key needed)", async () => {
  const expired = makeFakeSessionToken({ expires_at: 1000 })
  const fresh = makeFakeSessionToken({ expires_at: 4102444800, refresh_token: "rt_new_12345" })
  const freshPairs = formatArenaAuthCookiePairs(fresh)
  const persisted = []
  const seenCookies = []
  const fakeFetch = async (url, init = {}) => {
    const u = String(url)
    if (u.includes("/api/me")) {
      const headers = new Headers({ "content-type": "application/json" })
      for (const [k, v] of freshPairs) headers.append("set-cookie", `${k}=${v}; Path=/; Secure; HttpOnly`)
      return new Response(JSON.stringify({ user: { email: "test@example.com" } }), { status: 200, headers })
    }
    if (u.includes("/model-catalog")) {
      return new Response(JSON.stringify([{ arena: "text", models: [{ id: "m1", publicName: "m" }] }]), {
        status: 200,
        headers: { "content-type": "application/json" },
      })
    }
    if (u.includes("/stream/")) {
      seenCookies.push(String(init.headers?.Cookie || init.headers?.cookie || ""))
      return new Response('a0:"renewed ok"\nad:{"finishReason":"stop"}\n', {
        status: 200,
        headers: { "content-type": "text/plain" },
      })
    }
    return new Response("[]", { status: 200, headers: { "content-type": "application/json" } })
  }
  const hooks = createArenaProviderHooks(
    { client: { auth: { set: async (arg) => persisted.push(arg) } } },
    { fetchImpl: fakeFetch, getChromiumTransport: () => null },
  )
  const loader = await hooks.auth.loader(async () => ({
    type: "api",
    key: `arena-auth-prod-v1=${expired}`,
  }))
  const resp = await loader.fetch("https://arena.local/v1/chat/completions", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ model: "m", messages: [{ role: "user", content: "hi" }] }),
  })
  assert.equal(resp.status, 200)
  assert.equal(seenCookies.length, 1)
  assert.ok(!seenCookies[0].includes(expired), "must not send the expired token")
  assert.ok(seenCookies[0].includes(fresh), "must send the renewed token")
  assert.equal(persisted.length, 1)
  assert.equal(persisted[0].body.type, "api")
})

test("26. Image inputs are uploaded to arena.ai and attached to the evaluation payload", async () => {
  const hits = []
  let putCount = 0
  const pngBase64 =
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg=="

  const fakeServer = http.createServer(async (req, res) => {
    const chunks = []
    for await (const c of req) chunks.push(c)
    const raw = Buffer.concat(chunks)
    const text = raw.toString("utf8")
    let json = null
    try {
      json = text ? JSON.parse(text) : null
    } catch {
      json = null
    }
    hits.push({ url: req.url, method: req.method, body: json, bytes: raw.length })

    if (req.url === "/nextjs-api/model-catalog") {
      res.writeHead(200, { "content-type": "application/json" })
      res.end(
        JSON.stringify([
          {
            arena: "text",
            models: [
              {
                id: "uuid-vision",
                publicName: "vision-model",
                capabilities: { inputCapabilities: { text: true, image: true } },
              },
            ],
          },
        ]),
      )
      return
    }
    if (req.url === "/api/storage/generate-upload-url") {
      res.writeHead(200, { "content-type": "application/json" })
      res.end(JSON.stringify({ uploadUrl: `${origin}/r2/upload`, key: "user/abc-image.png" }))
      return
    }
    if (req.url === "/r2/upload" && req.method === "PUT") {
      putCount += 1
      res.writeHead(200)
      res.end("")
      return
    }
    if (req.url === "/api/storage/get-signed-url") {
      res.writeHead(200, { "content-type": "application/json" })
      res.end(JSON.stringify({ url: `${origin}/signed/user/abc-image.png?X-Amz-Expires=3600` }))
      return
    }
    res.writeHead(200, { "content-type": "text/plain; charset=utf-8" })
    res.write('a0:"red"\n')
    res.write('ad:{"finishReason":"stop","usage":{"promptTokens":12,"completionTokens":3}}\n')
    res.end()
  })

  await new Promise((r) => fakeServer.listen(0, "127.0.0.1", r))
  const origin = `http://127.0.0.1:${fakeServer.address().port}`
  try {
    const catalog = createModelCatalog({ origin })
    const client = createArenaClient({
      origin,
      modelCatalog: catalog,
      getChromiumTransport: () => null,
      getTransportMode: () => "node",
    })
    const resolveAuth = async () => ({ token: makeFakeSessionToken(), accountId: "acc-1" })

    const r1 = await client.handleOpenAIChat(
      {
        model: "vision-model",
        stream: false,
        messages: [
          {
            role: "user",
            content: [
              { type: "text", text: "What color is this image?" },
              { type: "image_url", image_url: { url: `data:image/png;base64,${pngBase64}` } },
            ],
          },
        ],
      },
      resolveAuth,
    )
    assert.equal(r1.status, 200)
    const j1 = await r1.json()
    assert.equal(j1.choices[0].message.content, "red")
    assert.deepEqual(j1.usage, { prompt_tokens: 12, completion_tokens: 3, total_tokens: 15 })

    const createHit = hits.find((h) => h.url === "/nextjs-api/stream/create-evaluation")
    assert.ok(createHit, "create-evaluation was called")
    assert.equal(createHit.body.userMessage.experimental_attachments.length, 1)
    assert.deepEqual(createHit.body.userMessage.experimental_attachments[0], {
      name: "user/abc-image.png",
      contentType: "image/png",
      url: `${origin}/signed/user/abc-image.png?X-Amz-Expires=3600`,
    })
    assert.ok(createHit.body.userMessage.content.includes("What color is this image?"))
    assert.equal(putCount, 1)

    // Image-only message must not send an empty prompt, and the cached image is not re-uploaded.
    const r2 = await client.handleOpenAIChat(
      {
        model: "vision-model",
        stream: false,
        messages: [
          {
            role: "user",
            content: [{ type: "image_url", image_url: { url: `data:image/png;base64,${pngBase64}` } }],
          },
        ],
      },
      resolveAuth,
    )
    assert.equal(r2.status, 200)
    const createHits = hits.filter((h) => h.url === "/nextjs-api/stream/create-evaluation")
    assert.ok(createHits.at(-1).body.userMessage.content.trim().length > 0)
    assert.equal(putCount, 1)

    // Streaming usage is emitted when stream_options.include_usage is requested.
    const r3 = await client.handleOpenAIChat(
      {
        model: "vision-model",
        stream: true,
        stream_options: { include_usage: true },
        messages: [{ role: "user", content: "Hi" }],
      },
      resolveAuth,
    )
    const sse = await r3.text()
    assert.ok(sse.includes('"usage":{"prompt_tokens":12,"completion_tokens":3,"total_tokens":15}'))
  } finally {
    fakeServer.close()
  }
})

test("27. Tool bridge keeps full descriptions, strengthens instructions, honors tool_choice none, and parses fenced JSON", async () => {
  const captured = []
  const longDescription = "Run JavaScript code. " + "Detail. ".repeat(120)
  let reply = '<client_tool_call>\n```json\n{"name":"get_weather","arguments":{"city":"Tokyo"}}\n```\n</client_tool_call>'

  const fakeServer = http.createServer(async (req, res) => {
    const chunks = []
    for await (const c of req) chunks.push(c)
    const text = Buffer.concat(chunks).toString("utf8")
    if (req.url === "/nextjs-api/model-catalog") {
      res.writeHead(200, { "content-type": "application/json" })
      res.end(JSON.stringify([{ arena: "text", models: [{ id: "uuid-m", publicName: "test-model" }] }]))
      return
    }
    captured.push(JSON.parse(text))
    res.writeHead(200, { "content-type": "text/plain; charset=utf-8" })
    res.end(`a0:${JSON.stringify(reply)}\nad:{"finishReason":"stop"}\n`)
  })

  await new Promise((r) => fakeServer.listen(0, "127.0.0.1", r))
  const origin = `http://127.0.0.1:${fakeServer.address().port}`
  try {
    const catalog = createModelCatalog({ origin })
    const client = createArenaClient({
      origin,
      modelCatalog: catalog,
      getChromiumTransport: () => null,
      getTransportMode: () => "node",
    })
    const resolveAuth = async () => ({ token: makeFakeSessionToken(), accountId: "acc-1" })
    const tools = [
      {
        type: "function",
        function: {
          name: "get_weather",
          description: longDescription,
          parameters: { type: "object", properties: { city: { type: "string" } } },
        },
      },
    ]

    const r1 = await client.handleOpenAIChat(
      {
        model: "test-model",
        stream: false,
        messages: [{ role: "user", content: "Weather?" }],
        tools,
        tool_choice: "auto",
      },
      resolveAuth,
    )
    const j1 = await r1.json()
    assert.equal(j1.choices[0].finish_reason, "tool_calls")
    assert.equal(j1.choices[0].message.tool_calls[0].function.name, "get_weather")
    assert.deepEqual(JSON.parse(j1.choices[0].message.tool_calls[0].function.arguments), {
      city: "Tokyo",
    })
    const prompt1 = captured[0].userMessage.content
    assert.ok(prompt1.includes("Detail. ".repeat(100)), "long description is preserved")
    assert.ok(prompt1.includes("Never claim a listed tool is unavailable"))
    assert.ok(prompt1.includes("<client_tool_call>"))

    // tool_choice: "none" sends no tool section and passes the model output through as text.
    reply = "Just text."
    const r2 = await client.handleOpenAIChat(
      {
        model: "test-model",
        stream: false,
        messages: [{ role: "user", content: "No tools" }],
        tools,
        tool_choice: "none",
      },
      resolveAuth,
    )
    const j2 = await r2.json()
    assert.equal(j2.choices[0].message.content, "Just text.")
    assert.ok(!captured[1].userMessage.content.includes("<client_tools>"))
  } finally {
    fakeServer.close()
  }
})

test("28. Tool-call aliases and Anthropic usage from ad: finish metadata", async () => {
  const splitter = createToolCallSplitter(["get_weather"])
  const emitted = splitter.push(
    'Thinking... <tool_call>{"name":"get_weather","arguments":{"city":"Paris"}}</tool_call> done',
  )
  const call = emitted.find((e) => e.type === "tool_call")
  assert.ok(call)
  assert.equal(call.call.name, "get_weather")
  assert.deepEqual(call.call.arguments, { city: "Paris" })
  const text = emitted.filter((e) => e.type === "text").map((e) => e.text).join("")
  assert.equal(text, "Thinking...  done")

  const fakeServer = http.createServer(async (req, res) => {
    const chunks = []
    for await (const c of req) chunks.push(c)
    if (req.url === "/nextjs-api/model-catalog") {
      res.writeHead(200, { "content-type": "application/json" })
      res.end(JSON.stringify([{ arena: "text", models: [{ id: "uuid-m", publicName: "test-model" }] }]))
      return
    }
    res.writeHead(200, { "content-type": "text/plain; charset=utf-8" })
    res.write('a0:"Hi"\n')
    res.write('ad:{"finishReason":"stop","usage":{"promptTokens":21,"completionTokens":4}}\n')
    res.end()
  })
  await new Promise((r) => fakeServer.listen(0, "127.0.0.1", r))
  const origin = `http://127.0.0.1:${fakeServer.address().port}`
  try {
    const client = createArenaClient({
      origin,
      modelCatalog: createModelCatalog({ origin }),
      getChromiumTransport: () => null,
      getTransportMode: () => "node",
    })
    const resp = await client.handleAnthropicMessages(
      { model: "test-model", stream: false, messages: [{ role: "user", content: "Hi" }] },
      async () => ({ token: makeFakeSessionToken(), accountId: "acc-1" }),
    )
    const json = await resp.json()
    assert.deepEqual(json.usage, { input_tokens: 21, output_tokens: 4 })
  } finally {
    fakeServer.close()
  }
})

test("29. Oversized prompts are trimmed to arena.ai's 120000-character limit and dropped-message images are not uploaded", async () => {
  const hits = []
  const pngA =
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg=="
  const pngB =
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg=="

  const fakeServer = http.createServer(async (req, res) => {
    const chunks = []
    for await (const c of req) chunks.push(c)
    const raw = Buffer.concat(chunks)
    const text = raw.toString("utf8")
    let json = null
    try {
      json = text ? JSON.parse(text) : null
    } catch {
      json = null
    }
    hits.push({ url: req.url, method: req.method, body: json })

    if (req.url === "/nextjs-api/model-catalog") {
      res.writeHead(200, { "content-type": "application/json" })
      res.end(
        JSON.stringify([
          {
            arena: "text",
            models: [
              {
                id: "uuid-vision",
                publicName: "vision-model",
                capabilities: { inputCapabilities: { text: true, image: true } },
              },
            ],
          },
        ]),
      )
      return
    }
    if (req.url === "/api/storage/generate-upload-url") {
      res.writeHead(200, { "content-type": "application/json" })
      res.end(JSON.stringify({ uploadUrl: `${origin}/r2/upload`, key: "user/uploaded-image.png" }))
      return
    }
    if (req.method === "PUT") {
      res.writeHead(200)
      res.end("")
      return
    }
    if (req.url === "/api/storage/get-signed-url") {
      res.writeHead(200, { "content-type": "application/json" })
      res.end(JSON.stringify({ url: `${origin}/signed/user/uploaded-image.png?X-Amz-Expires=3600` }))
      return
    }
    res.writeHead(200, { "content-type": "text/plain; charset=utf-8" })
    res.write('a0:"ok"\n')
    res.write('ad:{"finishReason":"stop"}\n')
    res.end()
  })

  await new Promise((r) => fakeServer.listen(0, "127.0.0.1", r))
  const origin = `http://127.0.0.1:${fakeServer.address().port}`
  try {
    const client = createArenaClient({
      origin,
      modelCatalog: createModelCatalog({ origin }),
      getChromiumTransport: () => null,
      getTransportMode: () => "node",
    })
    const resp = await client.handleOpenAIChat(
      {
        model: "vision-model",
        stream: false,
        messages: [
          { role: "system", content: "S".repeat(80000) },
          {
            role: "user",
            content: [
              { type: "text", text: "old question " + "A".repeat(50000) },
              { type: "image_url", image_url: { url: `data:image/png;base64,${pngA}` } },
            ],
          },
          { role: "assistant", content: "B".repeat(50000) },
          {
            role: "user",
            content: [
              { type: "text", text: "latest question" },
              { type: "image_url", image_url: { url: `data:image/png;base64,${pngB}` } },
            ],
          },
        ],
      },
      async () => ({ token: makeFakeSessionToken(), accountId: "acc-1" }),
    )
    assert.equal(resp.status, 200)
    const createHit = hits.find((h) => h.url === "/nextjs-api/stream/create-evaluation")
    assert.ok(createHit, "create-evaluation was called")
    const content = createHit.body.userMessage.content
    assert.ok(content.length <= 120000, `prompt length ${content.length} exceeds 120000`)
    assert.ok(content.startsWith("[System Instructions]\nSSSS"))
    assert.ok(content.includes("latest question"))
    assert.ok(content.includes("omitted to fit arena.ai's 120000-character message limit"))
    assert.ok(!content.includes("old question"))
    assert.equal(createHit.body.userMessage.experimental_attachments.length, 1)
    assert.equal(hits.filter((h) => h.url === "/api/storage/generate-upload-url").length, 1)
    assert.equal(hits.filter((h) => h.url === "/api/storage/get-signed-url").length, 1)
    assert.equal(hits.filter((h) => h.method === "PUT").length, 1)
  } finally {
    fakeServer.close()
  }
})

test("30. 'Invalid user message content' explains arena.ai's 120000-character message limit", () => {
  const out = explainArenaError(
    { status: 400, type: "api_error", message: '{"error":"Invalid user message content"}' },
    { id: "vision-model" },
  )
  assert.equal(out.status, 400)
  assert.equal(out.type, "invalid_request_error")
  assert.ok(out.message.includes("120000"))
})

test("31. 429 responses surface arena.ai's Retry-After wait time", async () => {
  const srv = http.createServer((req, res) => {
    if (req.url.startsWith("/nextjs-api/model-catalog")) {
      res.writeHead(200, { "content-type": "application/json" })
      return res.end(JSON.stringify([{ arena: "text", models: [{ id: "uuid-m", publicName: "test-model" }] }]))
    }
    res.writeHead(429, { "content-type": "application/json", "retry-after": "600" })
    res.end('{"error":"Too Many Requests","message":"Too Many Requests"}')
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
    const resp = await client.handleOpenAIChat(
      { model: "test-model", stream: false, messages: [{ role: "user", content: "Hi" }] },
      async () => ({ token: makeFakeSessionToken(), accountId: "acc-1" }),
    )
    assert.equal(resp.status, 429)
    assert.equal(resp.headers.get("retry-after"), "600")
    const json = await resp.json()
    assert.match(json.error.message, /约 10 分钟/)
    assert.match(json.error.message, /about 10 minute/)
  } finally {
    srv.close()
  }
})

test("32. Cookie sessions refresh during the 5-minute lead while still valid, and persist expires", async () => {
  const soon = makeFakeSessionToken({ expires_at: Math.floor(Date.now() / 1000) + 240 })
  const fresh = makeFakeSessionToken({ expires_at: 4102444800, refresh_token: "rt_new_12345" })
  const freshPairs = formatArenaAuthCookiePairs(fresh)
  const persisted = []
  const seenCookies = []
  let meCalls = 0
  const fakeFetch = async (url, init = {}) => {
    const u = String(url)
    if (u.includes("/api/me")) {
      meCalls++
      const headers = new Headers({ "content-type": "application/json" })
      for (const [k, v] of freshPairs) headers.append("set-cookie", `${k}=${v}; Path=/; Secure; HttpOnly`)
      return new Response(JSON.stringify({ user: { email: "test@example.com" } }), { status: 200, headers })
    }
    if (u.includes("/model-catalog")) {
      return new Response(JSON.stringify([{ arena: "text", models: [{ id: "m1", publicName: "m" }] }]), {
        status: 200,
        headers: { "content-type": "application/json" },
      })
    }
    if (u.includes("/stream/")) {
      seenCookies.push(String(init.headers?.Cookie || init.headers?.cookie || ""))
      return new Response('a0:"renewed ok"\nad:{"finishReason":"stop"}\n', {
        status: 200,
        headers: { "content-type": "text/plain" },
      })
    }
    return new Response("[]", { status: 200, headers: { "content-type": "application/json" } })
  }
  const hooks = createArenaProviderHooks(
    { client: { auth: { set: async (arg) => persisted.push(arg) } } },
    { fetchImpl: fakeFetch, getChromiumTransport: () => null },
  )
  const loader = await hooks.auth.loader(async () => ({
    type: "api",
    key: `arena-auth-prod-v1=${soon}`,
  }))
  const resp = await loader.fetch("https://arena.local/v1/chat/completions", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ model: "m", messages: [{ role: "user", content: "hi" }] }),
  })
  assert.equal(resp.status, 200)
  assert.equal(meCalls, 1)
  assert.ok(!seenCookies[0].includes(soon), "must not send the soon-to-expire token")
  assert.ok(seenCookies[0].includes(fresh), "must send the renewed token")
  assert.equal(persisted.length, 1)
  assert.equal(persisted[0].body.type, "api")
  assert.ok(persisted[0].body.expires > Date.now(), "persisted API auth must expose expires for scheduled refresh")
})

test("33. Expired cookie uses direct refresh_token exchange when Supabase anon key is configured", async () => {
  const expired = makeFakeSessionToken({ expires_at: 1000 })
  const fresh = makeFakeSessionToken({ expires_at: 4102444800 })
  let refreshCalls = 0
  let serverCalls = 0
  const authClient = {
    async refreshSession(args) {
      refreshCalls++
      assert.equal(args.supabaseAnonKey, "public-anon-key")
      assert.equal(args.token, expired)
      return { token: fresh, expiresAt: 4102444800 * 1000, accountId: "acc-1" }
    },
    async refreshViaArenaServer() {
      serverCalls++
      return null
    },
  }
  const fakeFetch = async (url) => {
    const u = String(url)
    if (u.includes("/model-catalog") || u.includes("/models")) {
      return new Response(JSON.stringify([{ arena: "text", models: [{ id: "m1", publicName: "m" }] }]), {
        status: 200,
        headers: { "content-type": "application/json" },
      })
    }
    return new Response('a0:"renewed"\nad:{"finishReason":"stop"}\n', {
      status: 200,
      headers: { "content-type": "text/plain" },
    })
  }
  const hooks = createArenaProviderHooks(
    {
      magpie: { option: (_provider, key) => (key === "supabase_anon_key" ? "public-anon-key" : undefined) },
    },
    { authClient, fetchImpl: fakeFetch, getChromiumTransport: () => null },
  )
  const loader = await hooks.auth.loader(async () => ({
    type: "api",
    key: `arena-auth-prod-v1=${expired}`,
  }))
  const resp = await loader.fetch("https://arena.local/v1/chat/completions", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ model: "m", messages: [{ role: "user", content: "hi" }] }),
  })
  assert.equal(resp.status, 200)
  const json = await resp.json()
  assert.equal(json.choices[0].message.content, "renewed")
  assert.equal(refreshCalls, 1)
  assert.equal(serverCalls, 0)
})

test("34. Node-direct requests during Chromium cooldown still carry a minted reCAPTCHA token", async () => {
  const token = makeFakeSessionToken()
  let mintCalls = 0
  let chromiumFetchCalls = 0
  const directBodies = []
  const fakeFetch = async (_url, init) => {
    directBodies.push(JSON.parse(init.body))
    return new Response('a0:"ok"\nad:{"finishReason":"stop"}\n', {
      status: 200,
      headers: { "content-type": "text/plain" },
    })
  }
  const fakeChromium = {
    async syncAuthCookies() {},
    async mintRecaptchaV3Token() {
      mintCalls += 1
      return `tok-${mintCalls}`
    },
    async fetch() {
      chromiumFetchCalls += 1
      throw new Error("page reload ... Cloudflare challenge")
    },
  }
  const client = createArenaClient({
    origin: "https://arena.local",
    modelCatalog: { resolveModel: async (m) => ({ id: m, upstreamId: m, modality: "chat" }) },
    fetchImpl: fakeFetch,
    getChromiumTransport: () => fakeChromium,
    getTransportMode: () => "auto",
  })
  const auth = async () => ({ token, accountId: "acc" })

  const r1 = await client.handleOpenAIChat(
    { model: "m", stream: false, messages: [{ role: "user", content: "first" }] },
    auth,
  )
  assert.equal(r1.status, 200)
  await r1.json()

  const r2 = await client.handleOpenAIChat(
    { model: "m", stream: false, messages: [{ role: "user", content: "second" }] },
    auth,
  )
  assert.equal(r2.status, 200)
  await r2.json()

  assert.equal(chromiumFetchCalls, 1)
  assert.equal(directBodies.length, 2)
  for (const body of directBodies) {
    assert.ok(body.recaptchaV3Token, "node-direct fallback must never send an empty recaptchaV3Token")
  }
})

test("35. Background profile defaults to trusted (reCAPTCHA score) with an isolated opt-out", () => {
  assert.equal(resolveBackgroundProfile(undefined), defaultChromiumProfileDir())
  assert.equal(resolveBackgroundProfile("trusted"), defaultChromiumProfileDir())
  assert.equal(resolveBackgroundProfile("ISOLATED"), defaultHeadlessProfileDir())
  assert.equal(resolveBackgroundProfile("fresh"), defaultHeadlessProfileDir())
})
