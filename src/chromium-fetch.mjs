import { spawn } from "node:child_process"
import crypto from "node:crypto"
import fs from "node:fs"
import net from "node:net"
import path from "node:path"
import {
  ARENA_AUTH_COOKIE,
  ARENA_DIRECT_URL,
  ARENA_ORIGIN,
  RECAPTCHA_ACTION,
  RECAPTCHA_SITEKEY,
  combineSplitArenaCookies,
  decodeArenaAuthSessionToken,
  defaultStateDir,
  extractAccountId,
  extractAuthExpiryMs,
  formatArenaAuthCookiePairs,
} from "./arena-auth.mjs"

const BROWSER_CANDIDATES = {
  darwin: [
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/Applications/Chromium.app/Contents/MacOS/Chromium",
    "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
    "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
    "/Applications/Google Chrome Canary.app/Contents/MacOS/Google Chrome Canary",
  ],
  win32: [
    "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
    "C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe",
    "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe",
    "C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe",
  ],
  linux: [
    "/usr/bin/google-chrome",
    "/usr/bin/google-chrome-stable",
    "/usr/bin/chromium",
    "/usr/bin/chromium-browser",
    "/usr/bin/microsoft-edge",
    "/snap/bin/chromium",
  ],
}

const FORBIDDEN_HEADERS = new Set([
  "accept-charset",
  "accept-encoding",
  "access-control-request-headers",
  "access-control-request-method",
  "connection",
  "content-length",
  "cookie",
  "cookie2",
  "date",
  "dnt",
  "expect",
  "host",
  "keep-alive",
  "origin",
  "referer",
  "te",
  "trailer",
  "transfer-encoding",
  "upgrade",
  "via",
])

export function defaultChromiumProfileDir() {
  return path.join(defaultStateDir(), "chromium-profile")
}

export function findChromiumBinary({ platform = process.platform, existsSync = fs.existsSync } = {}) {
  const explicit = String(process.env.ARENA_CHROMIUM_BIN || "").trim()
  if (explicit) return existsSync(explicit) ? explicit : null
  for (const candidate of BROWSER_CANDIDATES[platform] || []) {
    if (existsSync(candidate)) return candidate
  }
  return null
}

export function chromiumAvailable(options = {}) {
  return findChromiumBinary(options) !== null
}

export function filterFetchHeaders(headers) {
  const out = {}
  if (!headers) return out
  const entries =
    typeof headers.entries === "function" ? [...headers.entries()] : Object.entries(headers)
  for (const [k, v] of entries) {
    if (v === undefined || v === null) continue
    const lower = String(k).toLowerCase()
    if (FORBIDDEN_HEADERS.has(lower) || lower.startsWith("sec-") || lower.startsWith("proxy-")) {
      continue
    }
    out[k] = String(v)
  }
  return out
}

function getFreePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer()
    srv.unref()
    srv.on("error", reject)
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address()
      const port = typeof addr === "object" && addr ? addr.port : 0
      srv.close(() => resolve(port))
    })
  })
}

async function waitForCdpEndpoint(port, { timeoutMs = 15_000, signal } = {}) {
  const deadline = Date.now() + timeoutMs
  let lastErr = null
  while (Date.now() < deadline) {
    if (signal?.aborted) throw new Error("Chromium startup aborted")
    try {
      const resp = await fetch(`http://127.0.0.1:${port}/json/list`)
      if (resp.ok) {
        const list = await resp.json()
        if (Array.isArray(list)) return list
      }
    } catch (err) {
      lastErr = err
    }
    await new Promise((r) => setTimeout(r, 150))
  }
  throw new Error(`Timed out waiting for Chromium CDP on port ${port}: ${lastErr?.message || "no response"}`)
}

class CdpSession {
  constructor(wsUrl) {
    this.wsUrl = wsUrl
    this.ws = null
    this.nextId = 1
    this.pending = new Map()
    this.eventListeners = new Map()
    this.closed = false
  }

  async connect() {
    const WS = globalThis.WebSocket
    if (typeof WS !== "function") {
      throw new Error("Global WebSocket is required for Chromium CDP transport (Node 22+ or Bun).")
    }
    await new Promise((resolve, reject) => {
      const ws = new WS(this.wsUrl)
      this.ws = ws
      const onOpen = () => {
        ws.removeEventListener("error", onError)
        resolve()
      }
      const onError = (ev) => {
        ws.removeEventListener("open", onOpen)
        reject(new Error(`CDP WebSocket error: ${ev?.message || "connection failed"}`))
      }
      ws.addEventListener("open", onOpen, { once: true })
      ws.addEventListener("error", onError, { once: true })
      ws.addEventListener("message", (ev) => this._onMessage(ev.data))
      ws.addEventListener("close", () => this._onClose())
    })
  }

  _onMessage(raw) {
    let msg
    try {
      msg = JSON.parse(typeof raw === "string" ? raw : Buffer.from(raw).toString("utf8"))
    } catch {
      return
    }
    if (typeof msg.id === "number") {
      const entry = this.pending.get(msg.id)
      if (!entry) return
      this.pending.delete(msg.id)
      if (msg.error) {
        entry.reject(new Error(`CDP ${entry.method}: ${msg.error.message || JSON.stringify(msg.error)}`))
      } else {
        entry.resolve(msg.result)
      }
      return
    }
    if (msg.method) {
      const listeners = this.eventListeners.get(msg.method)
      if (listeners) {
        for (const fn of listeners) {
          try {
            fn(msg.params || {})
          } catch {
            // ignore listener errors
          }
        }
      }
    }
  }

  _onClose() {
    this.closed = true
    for (const [, entry] of this.pending) {
      entry.reject(new Error("CDP WebSocket closed"))
    }
    this.pending.clear()
  }

  on(method, fn) {
    if (!this.eventListeners.has(method)) this.eventListeners.set(method, new Set())
    this.eventListeners.get(method).add(fn)
    return () => this.eventListeners.get(method)?.delete(fn)
  }

  send(method, params = {}) {
    if (this.closed || !this.ws || this.ws.readyState !== 1) {
      return Promise.reject(new Error(`CDP session closed before sending ${method}`))
    }
    const id = this.nextId++
    return new Promise((resolve, reject) => {
      this.pending.set(id, { method, resolve, reject })
      this.ws.send(JSON.stringify({ id, method, params }))
    })
  }

  close() {
    this.closed = true
    try {
      this.ws?.close()
    } catch {
      // ignore
    }
    this.ws = null
  }
}

// CDP errors that only mean "the page is between documents" (initial load, Cloudflare
// challenge reload, redirect). They are safe to retry once a new main-frame context exists.
const TRANSIENT_CONTEXT_ERROR =
  /Cannot find default execution context|Cannot find context with specified id|Execution context was destroyed|Inspected target navigated or closed|Execution context is not available|Promise was collected/i

export function isTransientContextError(err) {
  return TRANSIENT_CONTEXT_ERROR.test(String(err?.message || err || ""))
}

const READY_PROBE = `(() => {
  try {
    const title = String(document.title || '');
    const cf = /just a moment|attention required|checking your browser|请稍候/i.test(title) ||
      !!document.querySelector('#challenge-form, #challenge-running, #cf-challenge-running, .cf-browser-verification, script[src*="/cdn-cgi/challenge-platform/"]');
    return { state: document.readyState, origin: location.origin, href: location.href, cf };
  } catch (e) {
    return { error: String(e && e.message || e) };
  }
})()`

const sleep = (ms) => new Promise((r) => setTimeout(r, ms))

export class ArenaChromiumTransport {
  constructor({
    binaryPath,
    profileDir = defaultChromiumProfileDir(),
    origin = ARENA_ORIGIN,
    recaptchaTtlMs = 100_000,
    pageReadyTimeoutMs = 45_000,
    headless = true,
  } = {}) {
    this.binaryPath = binaryPath || null
    this.profileDir = profileDir
    this.origin = String(origin || ARENA_ORIGIN).replace(/\/+$/, "")
    this.startUrl =
      this.origin === String(ARENA_ORIGIN).replace(/\/+$/, "") ? ARENA_DIRECT_URL : `${this.origin}/?mode=direct`
    this.recaptchaTtlMs = recaptchaTtlMs
    this.pageReadyTimeoutMs = pageReadyTimeoutMs
    this.headless = headless

    // Main-frame execution context tracking (fed by Runtime.executionContext* events)
    this.mainFrameId = ""
    this.mainContextId = 0
    this.contextEpoch = 0
    this.readyEpoch = -1

    this.proc = null
    this.port = 0
    this.cdp = null
    this.bootPromise = null
    this.bindingReady = false
    this.streamHandlers = new Map()
    // reqIds whose fetch script is actually running inside the current document
    this.startedStreams = new Set()
    this.lastSyncedToken = ""

    this.recaptchaToken = ""
    this.recaptchaTokenAt = 0
    this.pendingRecaptcha = null
  }

  async ensureStarted({ signal } = {}) {
    if (this.bindingReady && this.cdp && !this.cdp.closed && this.proc && this.proc.exitCode === null) {
      return this.cdp
    }
    if (this.bootPromise) return this.bootPromise

    // CDP socket dropped while Chromium is still alive: kill it first, otherwise a second
    // instance on the same --user-data-dir would fail on the profile lock.
    if (this.proc && this.proc.exitCode === null) {
      this.close()
    }

    this.bootPromise = (async () => {
      const bin = this.binaryPath || findChromiumBinary()
      if (!bin) {
        throw new Error(
          "No Chromium/Chrome/Edge/Brave binary found. Install Chrome or set ARENA_CHROMIUM_BIN.",
        )
      }
      fs.mkdirSync(this.profileDir, { recursive: true, mode: 0o700 })
      const port = await getFreePort()
      const args = [
        ...(this.headless ? ["--headless=new"] : []),
        `--remote-debugging-port=${port}`,
        `--user-data-dir=${this.profileDir}`,
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-blink-features=AutomationControlled",
        "--disable-background-timer-throttling",
        "--disable-renderer-backgrounding",
        "--disable-backgrounding-occluded-windows",
        "about:blank",
      ]
      if (process.platform === "linux" && process.getuid?.() === 0) {
        args.push("--no-sandbox")
      }

      const proc = spawn(bin, args, {
        stdio: "ignore",
        detached: false,
      })
      this.proc = proc
      this.port = port
      proc.once("exit", () => {
        if (this.proc !== proc) return
        this.cdp?.close()
        this.cdp = null
        this.proc = null
        this.bindingReady = false
        this.lastSyncedToken = ""
        this._failActiveStreams("Background Chromium exited during the request")
      })

      try {
        const targets = await waitForCdpEndpoint(port, { signal })
        const pageTarget = targets.find((t) => t.type === "page")
        if (!pageTarget?.webSocketDebuggerUrl) {
          throw new Error("Chromium started but no page target was exposed over CDP.")
        }

        const cdp = new CdpSession(pageTarget.webSocketDebuggerUrl)
        await cdp.connect()
        this._trackContexts(cdp)

        await cdp.send("Page.enable")
        const tree = await cdp.send("Page.getFrameTree").catch(() => null)
        if (tree?.frameTree?.frame?.id) this.mainFrameId = tree.frameTree.frame.id
        await cdp.send("Runtime.enable")
        await cdp.send("Network.enable")
        // Emulate focus without ever stealing the user's window focus
        await cdp.send("Emulation.setFocusEmulationEnabled", { enabled: true }).catch(() => {})

        // Bindings registered without a context name survive navigations.
        await cdp.send("Runtime.addBinding", { name: "__arenaBridgeStreamEmit" })
        cdp.on("Runtime.bindingCalled", (params) => {
          if (params.name !== "__arenaBridgeStreamEmit") return
          let evt
          try {
            evt = JSON.parse(params.payload)
          } catch {
            return
          }
          const handler = this.streamHandlers.get(evt.id)
          if (handler) handler(evt)
        })

        // Navigate only after every listener is in place, then wait for a real arena.ai
        // document (not about:blank, not a Cloudflare interstitial).
        await cdp.send("Page.navigate", { url: this.startUrl })
        this.cdp = cdp
        await this._waitForPageReady({ signal })

        this.bindingReady = true
        return cdp
      } catch (err) {
        this.close()
        throw err
      }
    })().finally(() => {
      this.bootPromise = null
    })

    return this.bootPromise
  }

  _trackContexts(cdp) {
    cdp.on("Page.frameNavigated", ({ frame }) => {
      if (frame && !frame.parentId) this.mainFrameId = frame.id
    })
    cdp.on("Runtime.executionContextCreated", ({ context }) => {
      const aux = context?.auxData || {}
      if (!aux.isDefault) return
      if (this.mainFrameId && aux.frameId && aux.frameId !== this.mainFrameId) return
      this.mainContextId = context.id
      this.contextEpoch += 1
    })
    cdp.on("Runtime.executionContextDestroyed", (params) => {
      const id = params?.executionContextId
      if (id && id === this.mainContextId) this._onMainContextGone()
    })
    cdp.on("Runtime.executionContextsCleared", () => this._onMainContextGone())
  }

  _onMainContextGone() {
    if (!this.mainContextId) return
    this.mainContextId = 0
    // The page that ran in-flight fetches is gone; their streams can never finish.
    this._failActiveStreams(
      { onlyStarted: true },
      "arena.ai page reloaded in background Chromium during the request (Cloudflare check or redirect); please retry",
    )
  }

  _failActiveStreams(opts, message) {
    if (typeof opts === "string") {
      message = opts
      opts = {}
    }
    const ids = opts?.onlyStarted ? [...this.startedStreams] : [...this.streamHandlers.keys()]
    this.startedStreams.clear()
    const handlers = []
    for (const id of ids) {
      const h = this.streamHandlers.get(id)
      if (h) handlers.push(h)
      this.streamHandlers.delete(id)
    }
    for (const handler of handlers) {
      try {
        handler({ type: "error", message })
      } catch {
        // ignore
      }
    }
  }

  async _probePage() {
    const cdp = this.cdp
    if (!cdp || cdp.closed) throw new Error("CDP session closed")
    const res = await cdp.send("Runtime.evaluate", { expression: READY_PROBE, returnByValue: true })
    return res?.result?.value || null
  }

  /**
   * Waits until the main frame holds a fully parsed same-origin arena.ai document that is not
   * a Cloudflare challenge. Context-loss errors while the page is switching documents are
   * expected and simply polled through.
   */
  async _waitForPageReady({ signal, timeoutMs = this.pageReadyTimeoutMs } = {}) {
    const deadline = Date.now() + timeoutMs
    let last = null
    let offOriginSince = 0
    let renavigated = false
    while (Date.now() < deadline) {
      if (signal?.aborted) throw new Error("Aborted waiting for arena.ai page")
      if (!this.cdp || this.cdp.closed) throw new Error("Background Chromium closed while loading arena.ai")
      let probe = null
      const epochBefore = this.contextEpoch
      try {
        probe = await this._probePage()
      } catch (err) {
        if (!isTransientContextError(err)) throw err
      }
      if (probe && !probe.error) {
        last = probe
        const sameOrigin = probe.origin === this.origin
        if (sameOrigin && !probe.cf && (probe.state === "interactive" || probe.state === "complete")) {
          if (this.mainContextId && this.contextEpoch === epochBefore) {
            this.readyEpoch = epochBefore
            return probe
          }
        }
        if (!sameOrigin && !probe.cf) {
          offOriginSince ||= Date.now()
          // Stuck on about:blank / an error page: kick the navigation once more.
          if (!renavigated && Date.now() - offOriginSince > 5_000) {
            renavigated = true
            await this.cdp.send("Page.navigate", { url: this.startUrl }).catch(() => {})
          }
        } else {
          offOriginSince = 0
        }
      }
      await sleep(250)
    }
    const where = last?.href ? ` (last page: ${last.href}${last.cf ? ", Cloudflare challenge" : ""})` : ""
    throw new Error(
      `arena.ai did not finish loading in background Chromium within ${Math.round(timeoutMs / 1000)}s${where}. Check the network/proxy, or sign in again via browser login.`,
    )
  }

  /**
   * Runtime.evaluate that survives the page switching documents: waits for a ready arena.ai
   * page and retries on "Cannot find default execution context" and friends.
   */
  async _evaluate(params, { signal, timeoutMs = this.pageReadyTimeoutMs } = {}) {
    const deadline = Date.now() + timeoutMs
    let lastErr = null
    // Re-verify whenever the main document changed since it was last confirmed ready, so
    // nothing runs on a Cloudflare interstitial that is about to replace itself.
    const pageChanged = () => !this.mainContextId || this.readyEpoch !== this.contextEpoch
    let needReady = pageChanged()
    while (Date.now() < deadline) {
      if (signal?.aborted) throw signal.reason || new Error("Aborted")
      const cdp = await this.ensureStarted({ signal })
      if (needReady || pageChanged()) {
        await this._waitForPageReady({ signal, timeoutMs: Math.max(1_000, deadline - Date.now()) })
        needReady = false
      }
      try {
        return await cdp.send("Runtime.evaluate", params)
      } catch (err) {
        if (!isTransientContextError(err)) throw err
        lastErr = err
        needReady = true
        await sleep(200)
      }
    }
    throw lastErr || new Error("Timed out waiting for an arena.ai execution context")
  }

  async syncAuthCookies(token, extraCookies = {}, { signal } = {}) {
    const cleanToken = String(token || "").trim()
    const cdp = await this.ensureStarted({ signal })
    if (cleanToken && cleanToken === this.lastSyncedToken) return

    // Clear stale arena-auth-prod-v1 chunks so old chunks cannot corrupt the session
    const existing = await cdp.send("Network.getCookies", { urls: [this.origin] }).catch(() => ({ cookies: [] }))
    for (const c of existing.cookies || []) {
      if (c.name === ARENA_AUTH_COOKIE || c.name.startsWith(`${ARENA_AUTH_COOKIE}.`)) {
        await cdp
          .send("Network.deleteCookies", { name: c.name, domain: c.domain, path: c.path || "/" })
          .catch(() => {})
      }
    }

    const pairs = formatArenaAuthCookiePairs(cleanToken)
    for (const [name, value] of pairs) {
      await cdp.send("Network.setCookie", {
        name,
        value,
        domain: ".arena.ai",
        path: "/",
        secure: true,
        sameSite: "Lax",
      })
    }

    if (extraCookies && typeof extraCookies === "object") {
      for (const [name, value] of Object.entries(extraCookies)) {
        if (!name || !value) continue
        if (name === ARENA_AUTH_COOKIE || name.startsWith(`${ARENA_AUTH_COOKIE}.`)) continue
        await cdp
          .send("Network.setCookie", {
            name,
            value: String(value),
            domain: ".arena.ai",
            path: "/",
            secure: true,
            sameSite: "Lax",
          })
          .catch(() => {})
      }
    }

    this.lastSyncedToken = cleanToken
  }

  async mintRecaptchaV3Token({
    sitekey = RECAPTCHA_SITEKEY,
    action = RECAPTCHA_ACTION,
    force = false,
    signal,
  } = {}) {
    if (!force && this.recaptchaToken && Date.now() - this.recaptchaTokenAt < this.recaptchaTtlMs) {
      return this.recaptchaToken
    }
    if (this.pendingRecaptcha) return this.pendingRecaptcha

    this.pendingRecaptcha = (async () => {
      const expr = `(async () => {
        const fallbackKey = ${JSON.stringify(sitekey)};
        const actionName = ${JSON.stringify(action)};
        let key = fallbackKey;
        const scripts = Array.from(document.querySelectorAll('script[src*="recaptcha"]'));
        for (const s of scripts) {
          const m = String(s.src || '').match(/render=([0-9A-Za-z_-]{10,120})/);
          if (m && m[1] && m[1] !== 'explicit') { key = m[1]; break; }
        }
        const deadline = Date.now() + 25000;
        while (Date.now() < deadline) {
          const g = (window.grecaptcha && window.grecaptcha.enterprise) || window.grecaptcha;
          if (g && typeof g.execute === 'function') {
            return await new Promise((resolve, reject) => {
              const run = () => Promise.resolve(g.execute(key, { action: actionName })).then(resolve, reject);
              if (typeof g.ready === 'function') g.ready(run);
              else run();
            });
          }
          await new Promise((r) => setTimeout(r, 250));
        }
        throw new Error('grecaptcha.enterprise not loaded on arena.ai page');
      })()`

      const evalRes = await this._evaluate(
        { expression: expr, awaitPromise: true, returnByValue: true },
        { signal },
      )
      if (evalRes?.exceptionDetails) {
        const detail =
          evalRes.exceptionDetails.exception?.description ||
          evalRes.exceptionDetails.text ||
          "reCAPTCHA execution failed"
        throw new Error(detail)
      }
      const token = String(evalRes?.result?.value || "").trim()
      if (!token) throw new Error("Empty reCAPTCHA v3 token returned from arena.ai page")
      this.recaptchaToken = token
      this.recaptchaTokenAt = Date.now()
      return token
    })().finally(() => {
      this.pendingRecaptcha = null
    })

    return this.pendingRecaptcha
  }

  /**
   * Executes a same-origin streaming fetch inside the headless Chromium arena.ai tab,
   * returning a standard Web Response(ReadableStream).
   */
  async fetch(url, init = {}) {
    const cdp = await this.ensureStarted({ signal: init.signal })
    const reqId = crypto.randomUUID()
    const headers = filterFetchHeaders(init.headers)
    const method = String(init.method || "GET").toUpperCase()
    let bodyStr = null
    if (init.body !== undefined && init.body !== null) {
      if (typeof init.body === "string") bodyStr = init.body
      else if (Buffer.isBuffer(init.body) || init.body instanceof Uint8Array) {
        bodyStr = Buffer.from(init.body).toString("utf8")
      } else {
        bodyStr = String(init.body)
      }
    }

    let resolveMeta
    let rejectMeta
    const metaPromise = new Promise((resolve, reject) => {
      resolveMeta = resolve
      rejectMeta = reject
    })

    let streamController = null
    const bufferedChunks = []
    let streamEnded = false
    let streamError = null

    const readable = new ReadableStream({
      start(controller) {
        streamController = controller
        while (bufferedChunks.length > 0) {
          controller.enqueue(bufferedChunks.shift())
        }
        if (streamError) controller.error(streamError)
        else if (streamEnded) controller.close()
      },
      cancel: () => {
        this.streamHandlers.delete(reqId)
        this.startedStreams.delete(reqId)
        cdp
          .send("Runtime.evaluate", {
            expression: `window.__arenaBridgeAborts && window.__arenaBridgeAborts[${JSON.stringify(reqId)}] && window.__arenaBridgeAborts[${JSON.stringify(reqId)}].abort()`,
          })
          .catch(() => {})
      },
    })

    this.streamHandlers.set(reqId, (evt) => {
      if (evt.type === "meta") {
        resolveMeta({ status: evt.status, statusText: evt.statusText || "", headers: evt.headers || [] })
      } else if (evt.type === "chunk") {
        const bytes = new Uint8Array(Buffer.from(evt.b64 || "", "base64"))
        if (streamController) streamController.enqueue(bytes)
        else bufferedChunks.push(bytes)
      } else if (evt.type === "end") {
        this.streamHandlers.delete(reqId)
        this.startedStreams.delete(reqId)
        if (streamController) streamController.close()
        else streamEnded = true
      } else if (evt.type === "error") {
        this.streamHandlers.delete(reqId)
        this.startedStreams.delete(reqId)
        const err = new Error(evt.message || "Chromium fetch failed")
        rejectMeta(err)
        if (streamController) streamController.error(err)
        else streamError = err
      }
    })

    const onAbort = () => {
      this.streamHandlers.delete(reqId)
      this.startedStreams.delete(reqId)
      const err = init.signal?.reason || new Error("Aborted")
      rejectMeta(err)
      cdp
        .send("Runtime.evaluate", {
          expression: `window.__arenaBridgeAborts && window.__arenaBridgeAborts[${JSON.stringify(reqId)}] && window.__arenaBridgeAborts[${JSON.stringify(reqId)}].abort()`,
        })
        .catch(() => {})
    }
    if (init.signal) {
      if (init.signal.aborted) {
        onAbort()
        return metaPromise
      }
      init.signal.addEventListener("abort", onAbort, { once: true })
    }

    const expr = `(async () => {
      const id = ${JSON.stringify(reqId)};
      const emit = (obj) => window.__arenaBridgeStreamEmit(JSON.stringify({ id, ...obj }));
      window.__arenaBridgeAborts = window.__arenaBridgeAborts || {};
      const ac = new AbortController();
      window.__arenaBridgeAborts[id] = ac;
      const toBase64 = (u8) => {
        let bin = '';
        const step = 0x8000;
        for (let i = 0; i < u8.length; i += step) {
          bin += String.fromCharCode.apply(null, u8.subarray(i, i + step));
        }
        return btoa(bin);
      };
      try {
        const res = await fetch(${JSON.stringify(String(url))}, {
          method: ${JSON.stringify(method)},
          headers: ${JSON.stringify(headers)},
          body: ${bodyStr === null ? "undefined" : JSON.stringify(bodyStr)},
          credentials: 'include',
          signal: ac.signal,
        });
        const hdrs = [];
        res.headers.forEach((v, k) => hdrs.push([k, v]));
        emit({ type: 'meta', status: res.status, statusText: res.statusText, headers: hdrs });
        if (!res.body) {
          emit({ type: 'end' });
          return;
        }
        const reader = res.body.getReader();
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          if (value && value.length) emit({ type: 'chunk', b64: toBase64(value) });
        }
        emit({ type: 'end' });
      } catch (err) {
        emit({ type: 'error', message: err && err.message ? err.message : String(err) });
      } finally {
        delete window.__arenaBridgeAborts[id];
      }
    })()`

    // Retried on context loss: the send fails before the page runs anything, so the
    // request is never issued twice.
    this._evaluate({ expression: expr, awaitPromise: false }, { signal: init.signal })
      .then((res) => {
        if (this.streamHandlers.has(reqId)) this.startedStreams.add(reqId)
        if (res?.exceptionDetails) {
          throw new Error(
            res.exceptionDetails.exception?.description || res.exceptionDetails.text || "Chromium fetch failed to start",
          )
        }
      })
      .catch((err) => {
        this.streamHandlers.delete(reqId)
        this.startedStreams.delete(reqId)
        rejectMeta(err)
      })

    const meta = await metaPromise.finally(() => {
      init.signal?.removeEventListener?.("abort", onAbort)
    })

    const resHeaders = new Headers()
    for (const [k, v] of meta.headers) {
      resHeaders.append(k, v)
    }
    return new Response(readable, {
      status: meta.status,
      statusText: meta.statusText,
      headers: resHeaders,
    })
  }

  close() {
    this.cdp?.close()
    this.cdp = null
    this.bindingReady = false
    this.lastSyncedToken = ""
    this.mainContextId = 0
    this.recaptchaToken = ""
    this.recaptchaTokenAt = 0
    this._failActiveStreams("Background Chromium transport was closed")
    if (this.proc && this.proc.exitCode === null) {
      try {
        this.proc.kill("SIGTERM")
      } catch {
        // ignore
      }
    }
    this.proc = null
  }
}

let sharedTransport = null

export function getSharedChromiumTransport(options = {}) {
  if (!sharedTransport) {
    sharedTransport = new ArenaChromiumTransport(options)
  }
  return sharedTransport
}

export function closeSharedChromiumTransport() {
  if (sharedTransport) {
    sharedTransport.close()
    sharedTransport = null
  }
}

/**
 * Launches a visible Chromium window with a dedicated login profile so the user can
 * sign in to arena.ai via Google / GitHub / Email, then captures the complete chunked
 * `arena-auth-prod-v1` cookie and closes the window.
 */
export async function interactiveBrowserLogin({
  binaryPath,
  profileDir = defaultChromiumProfileDir(),
  origin = ARENA_ORIGIN,
  timeoutMs = 5 * 60 * 1000,
  signal,
} = {}) {
  const bin = binaryPath || findChromiumBinary()
  if (!bin) {
    throw new Error(
      "No Chromium/Chrome/Edge/Brave binary found. Install Chrome or set ARENA_CHROMIUM_BIN.",
    )
  }
  // Close any headless instance sharing this profile before opening a visible window
  closeSharedChromiumTransport()

  fs.mkdirSync(profileDir, { recursive: true, mode: 0o700 })
  const port = await getFreePort()
  const args = [
    `--remote-debugging-port=${port}`,
    `--user-data-dir=${profileDir}`,
    "--no-first-run",
    "--no-default-browser-check",
    "--disable-blink-features=AutomationControlled",
    `${String(origin).replace(/\/+$/, "")}/?mode=direct`,
  ]

  const proc = spawn(bin, args, { stdio: "ignore", detached: false })
  let cdp = null
  try {
    const targets = await waitForCdpEndpoint(port, { timeoutMs: 15_000, signal })
    const pageTarget = targets.find((t) => t.type === "page")
    if (!pageTarget?.webSocketDebuggerUrl) {
      throw new Error("Browser opened but no page target was available.")
    }
    cdp = new CdpSession(pageTarget.webSocketDebuggerUrl)
    await cdp.connect()
    await cdp.send("Network.enable")

    const deadline = Date.now() + timeoutMs
    while (Date.now() < deadline) {
      if (signal?.aborted) throw new Error("Browser login cancelled")
      if (proc.exitCode !== null) {
        throw new Error("Browser window was closed before Arena sign-in completed.")
      }
      const res = await cdp.send("Network.getCookies", { urls: [origin] }).catch(() => ({ cookies: [] }))
      const { token, extraCookies } = combineSplitArenaCookies(res.cookies || [])
      if (token && decodeArenaAuthSessionToken(token)?.access_token) {
        return {
          token,
          expiresAt: extractAuthExpiryMs(token) || Date.now() + 55 * 60 * 1000,
          accountId: extractAccountId(token),
          extraCookies,
        }
      }
      await new Promise((r) => setTimeout(r, 1000))
    }
    throw new Error("Timed out waiting for Arena browser sign-in.")
  } finally {
    cdp?.close()
    if (proc.exitCode === null) {
      try {
        proc.kill("SIGTERM")
      } catch {
        // ignore
      }
    }
  }
}
