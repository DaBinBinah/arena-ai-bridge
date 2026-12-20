import { execFileSync, spawn } from "node:child_process"
import crypto from "node:crypto"
import fs from "node:fs"
import net from "node:net"
import os from "node:os"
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
  isFresherSameSession,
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

// arena.ai's reCAPTCHA Enterprise gives a low score to headless Chrome and asks for an
// interactive v2 challenge, which the plugin cannot solve. A normal (non-headless) Chrome
// window placed offscreen still gets a normal score while staying invisible to the user.
export const OFFSCREEN_WINDOW_ARGS = ["--window-position=-32000,-32000", "--window-size=1,1"]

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

/** Profile used by the visible browser-login window. */
export function defaultChromiumProfileDir() {
  return path.join(defaultStateDir(), "chromium-profile")
}

/**
 * Profile used only by the background (headless) transport. Kept separate from the login
 * profile so an open login window, or an orphaned headless Chrome from an older plugin
 * version, can never hold the lock the transport needs. Auth cookies are injected over
 * CDP on every launch, so this profile carries no credentials of its own.
 */
export function defaultHeadlessProfileDir() {
  return path.join(defaultStateDir(), "chromium-headless-profile")
}

const SINGLETON_FILES = ["SingletonLock", "SingletonSocket", "SingletonCookie"]

function pidAlive(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return false
  try {
    process.kill(pid, 0)
    return true
  } catch (err) {
    return err?.code === "EPERM"
  }
}

function processCommandLine(pid) {
  if (process.platform === "win32") return ""
  try {
    return execFileSync("ps", ["-p", String(pid), "-o", "command="], { encoding: "utf8", timeout: 3000 }).trim()
  } catch {
    return ""
  }
}

/** PIDs of headless Chromium processes whose --user-data-dir is exactly `profileDir`. */
export function findHeadlessChromiumPids(profileDir, { platform = process.platform, psOutput } = {}) {
  if (platform === "win32") return []
  let out = psOutput
  if (out === undefined) {
    try {
      out = execFileSync("ps", ["-axo", "pid=,command="], { encoding: "utf8", timeout: 5000, maxBuffer: 16 * 1024 * 1024 })
    } catch {
      return []
    }
  }
  const flag = `--user-data-dir=${profileDir}`
  const pids = []
  for (const line of String(out).split("\n")) {
    const m = line.match(/^\s*(\d+)\s+(.*)$/)
    if (!m) continue
    const cmd = m[2]
    // Only the browser (top-level) process: helpers carry --type=renderer|gpu-process|...
    if (cmd.includes("--type=")) continue
    if (!cmd.includes("--headless")) continue
    const idx = cmd.indexOf(flag)
    if (idx === -1) continue
    const next = cmd.charAt(idx + flag.length)
    if (next && next !== " ") continue // a different dir that merely starts with this path
    pids.push(Number(m[1]))
  }
  return pids.filter((pid) => pid !== process.pid)
}

async function killPids(pids, { graceMs = 3000 } = {}) {
  const live = pids.filter(pidAlive)
  for (const pid of live) {
    try {
      process.kill(pid, "SIGTERM")
    } catch {
      // ignore
    }
  }
  const deadline = Date.now() + graceMs
  while (Date.now() < deadline && live.some(pidAlive)) await sleep(100)
  for (const pid of live) {
    if (!pidAlive(pid)) continue
    try {
      process.kill(pid, "SIGKILL")
    } catch {
      // ignore
    }
  }
  return live.length
}

function parentPid(pid) {
  try {
    const out = execFileSync("ps", ["-o", "ppid=", "-p", String(pid)], { encoding: "utf8", timeout: 5000 })
    const ppid = Number(String(out).trim())
    return Number.isFinite(ppid) ? ppid : 0
  } catch {
    return 0
  }
}

/** True when `pid`'s parent is gone (re-parented to init/launchd), i.e. nobody drives it. */
export function isOrphanPid(pid, { getParent = parentPid, isAlive = pidAlive } = {}) {
  const ppid = getParent(pid)
  if (!ppid) return false
  return ppid === 1 || !isAlive(ppid)
}

function readSingletonLock(profileDir) {
  try {
    const target = fs.readlinkSync(path.join(profileDir, "SingletonLock"))
    const m = String(target).match(/^(.*)-(\d+)$/)
    return m ? { host: m[1], pid: Number(m[2]) } : null
  } catch {
    return null
  }
}

/**
 * Makes a dedicated headless profile launchable: terminates orphaned headless Chromium
 * processes still using it (left behind when the host reloads the plugin) and removes
 * stale Singleton* lock files. Never touches a process that is not a headless Chromium on
 * exactly this --user-data-dir.
 */
export async function releaseHeadlessProfile(profileDir, { isOrphan = isOrphanPid } = {}) {
  // A headless Chromium whose parent is still alive belongs to a running transport (another
  // plugin host, or the standalone gateway). Killing it would cut that transport's requests
  // and throw away the cookies arena.ai rotated in it, so only true orphans are reaped.
  const found = findHeadlessChromiumPids(profileDir)
  const orphans = found.filter((pid) => isOrphan(pid))
  const killed = orphans.length ? await killPids(orphans) : 0
  if (found.length > orphans.length) {
    return { killed, cleared: false, heldBy: found.find((pid) => !orphans.includes(pid)) }
  }

  const lock = readSingletonLock(profileDir)
  if (lock && lock.host === os.hostname() && pidAlive(lock.pid)) {
    const cmd = processCommandLine(lock.pid)
    if (cmd.includes("--headless") && cmd.includes(`--user-data-dir=${profileDir}`) && isOrphan(lock.pid)) {
      await killPids([lock.pid])
    } else {
      // Held by something we do not own (e.g. a visible window on this dir): leave it.
      return { killed, cleared: false, heldBy: lock.pid }
    }
  }
  let cleared = false
  for (const name of SINGLETON_FILES) {
    try {
      fs.unlinkSync(path.join(profileDir, name))
      cleared = true
    } catch {
      // missing is fine
    }
  }
  return { killed, cleared, heldBy: 0 }
}

/** Reads `<profile>/DevToolsActivePort` (written by Chromium for --remote-debugging-port=0). */
export function readDevToolsActivePort(profileDir) {
  try {
    const [portLine] = fs.readFileSync(path.join(profileDir, "DevToolsActivePort"), "utf8").split(/\r?\n/)
    const port = Number(portLine)
    return Number.isInteger(port) && port > 0 ? port : 0
  } catch {
    return 0
  }
}

const liveChildren = new Set()
let exitHookInstalled = false
function trackChild(proc) {
  liveChildren.add(proc)
  proc.once("exit", () => liveChildren.delete(proc))
  if (exitHookInstalled) return
  exitHookInstalled = true
  // Don't leave headless Chromium running after the host process exits.
  process.once("exit", () => {
    for (const child of liveChildren) {
      try {
        child.kill("SIGKILL")
      } catch {
        // ignore
      }
    }
  })
}

// Chromium-based browsers in preference order, as <vendor dirs...>/<exe> under a Windows
// install root. Chrome installs per user (under %LOCALAPPDATA%) when the user isn't an admin.
const WINDOWS_BROWSERS = [
  ["Google", "Chrome", "Application", "chrome.exe"],
  ["Microsoft", "Edge", "Application", "msedge.exe"],
  ["BraveSoftware", "Brave-Browser", "Application", "brave.exe"],
  ["Chromium", "Application", "chrome.exe"],
]

/** Every path worth checking for a Chromium-based browser on `platform`, in preference order. */
export function browserCandidates({ platform = process.platform, env = process.env, homedir = os.homedir() } = {}) {
  if (platform === "win32") {
    const roots = [
      env.LOCALAPPDATA,
      env.ProgramFiles ?? env.PROGRAMFILES,
      env["ProgramFiles(x86)"] ?? env["PROGRAMFILES(X86)"],
      env.ProgramW6432,
      "C:\\Program Files",
      "C:\\Program Files (x86)",
    ].filter(Boolean)
    const uniqueRoots = [...new Set(roots.map((r) => String(r).replace(/[\\/]+$/, "")))]
    const out = []
    for (const parts of WINDOWS_BROWSERS) {
      for (const root of uniqueRoots) out.push(path.win32.join(root, ...parts))
    }
    return [...new Set([...out, ...BROWSER_CANDIDATES.win32])]
  }
  if (platform === "darwin") {
    const system = BROWSER_CANDIDATES.darwin
    // Apps dragged into ~/Applications instead of /Applications
    const user = homedir ? system.map((p) => path.posix.join(homedir, p)) : []
    return [...system, ...user]
  }
  return [
    ...(BROWSER_CANDIDATES[platform] || BROWSER_CANDIDATES.linux),
    "/opt/google/chrome/chrome",
    "/usr/bin/brave-browser",
    "/opt/brave.com/brave/brave",
  ]
}

/** Browser paths Windows registered under App Paths (covers installs on other drives). */
export function windowsRegisteredBrowsers({ query } = {}) {
  const run =
    query ||
    ((key) => {
      try {
        return execFileSync("reg", ["query", key, "/ve"], { encoding: "utf8", timeout: 5000, windowsHide: true })
      } catch {
        return ""
      }
    })
  const found = []
  for (const exe of ["chrome.exe", "msedge.exe", "brave.exe"]) {
    for (const hive of ["HKCU", "HKLM"]) {
      const out = run(`${hive}\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths\\${exe}`)
      const m = String(out || "").match(/REG_(?:EXPAND_)?SZ\s+(.+?)\s*$/m)
      if (m) found.push(m[1].replace(/^"|"$/g, "").replace(/%([^%]+)%/g, (_, v) => process.env[v] ?? `%${v}%`))
    }
  }
  return found
}

export function findChromiumBinary({
  platform = process.platform,
  existsSync = fs.existsSync,
  env = process.env,
  homedir = os.homedir(),
  queryRegistry,
} = {}) {
  const explicit = String(env.ARENA_CHROMIUM_BIN || "").trim()
  if (explicit) return existsSync(explicit) ? explicit : null
  for (const candidate of browserCandidates({ platform, env, homedir })) {
    if (existsSync(candidate)) return candidate
  }
  if (platform === "win32") {
    for (const candidate of windowsRegisteredBrowsers({ query: queryRegistry })) {
      if (existsSync(candidate)) return candidate
    }
  }
  return null
}

export function chromiumAvailable(options = {}) {
  return findChromiumBinary(options) !== null
}

function deHeadlessBrands(list) {
  if (!Array.isArray(list)) return undefined
  return list.map((b) => ({
    brand: String(b?.brand || "").replace(/^HeadlessChrome$/, "Google Chrome"),
    version: String(b?.version || ""),
  }))
}

/**
 * Turns what headless Chromium reports about itself (navigator.userAgent / userAgentData)
 * into Network.setUserAgentOverride params that look like regular Chrome. Returns null
 * when there is nothing headless to hide.
 */
function clientHintPlatform(userAgent) {
  if (/Windows/.test(userAgent)) return "Windows"
  if (/Mac OS X|Macintosh/.test(userAgent)) return "macOS"
  if (/CrOS/.test(userAgent)) return "Chrome OS"
  if (/Android/.test(userAgent)) return "Android"
  if (/Linux/.test(userAgent)) return "Linux"
  return ""
}

export function buildUserAgentOverride({ ua, hi, mobile, brands, platform } = {}) {
  const userAgent = String(ua || "")
  if (!userAgent) return null
  const brandList = hi?.brands || brands
  const headless =
    userAgent.includes("HeadlessChrome") ||
    (Array.isArray(brandList) && brandList.some((b) => /HeadlessChrome/.test(String(b?.brand))))
  if (!headless) return null
  const out = { userAgent: userAgent.replaceAll("HeadlessChrome", "Chrome") }
  // userAgentData is unavailable on about:blank (not a secure context); synthesize the
  // brands from the UA version so client hints aren't empty, which is itself a tell.
  const major = (userAgent.match(/(?:Headless)?Chrome\/(\d+)/) || [])[1]
  const fallbackBrands = major
    ? [
        { brand: "Google Chrome", version: major },
        { brand: "Chromium", version: major },
        { brand: "Not_A Brand", version: "24" },
      ]
    : null
  const finalBrands = Array.isArray(brandList) && brandList.length ? deHeadlessBrands(brandList) : fallbackBrands
  if (finalBrands) {
    out.userAgentMetadata = {
      brands: finalBrands,
      ...(hi?.fullVersionList ? { fullVersionList: deHeadlessBrands(hi.fullVersionList) } : {}),
      platform: String(hi?.platform || platform || clientHintPlatform(userAgent)),
      platformVersion: String(hi?.platformVersion || ""),
      architecture: String(hi?.architecture || ""),
      model: String(hi?.model || ""),
      mobile: !!mobile,
      ...(hi?.bitness ? { bitness: String(hi.bitness) } : {}),
      ...(typeof hi?.wow64 === "boolean" ? { wow64: hi.wow64 } : {}),
    }
  }
  return out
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
    profileDir = defaultHeadlessProfileDir(),
    origin = ARENA_ORIGIN,
    recaptchaTtlMs = 100_000,
    pageReadyTimeoutMs = 45_000,
    startupTimeoutMs = 30_000,
    headless = true,
    extraArgs = [],
  } = {}) {
    this.binaryPath = binaryPath || null
    this.profileDir = profileDir
    this.origin = String(origin || ARENA_ORIGIN).replace(/\/+$/, "")
    this.startUrl =
      this.origin === String(ARENA_ORIGIN).replace(/\/+$/, "") ? ARENA_DIRECT_URL : `${this.origin}/?mode=direct`
    this.recaptchaTtlMs = recaptchaTtlMs
    this.pageReadyTimeoutMs = pageReadyTimeoutMs
    this.startupTimeoutMs = startupTimeoutMs
    this.headless = headless
    this.extraArgs = Array.isArray(extraArgs) ? extraArgs : []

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
    this._authLock = null

    this.recaptchaToken = ""
    this.recaptchaTokenAt = 0
    this.pendingRecaptcha = null
    // Set when syncAuthCookies writes credentials: the already-open page may still hold
    // the signed-out UI / old anonymous reCAPTCHA state, so refresh it once before fetching.
    this.authCookiesStale = false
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
      const { proc, port, targets } = await this._launchWithFallback(bin, { signal })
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
        // Headless Chrome announces itself as "HeadlessChrome" in the UA and client hints,
        // which Cloudflare answers with an endless challenge. Present as regular Chrome.
        if (this.headless) await this._applyUserAgentOverride(cdp)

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

  async _applyUserAgentOverride(cdp) {
    try {
      const res = await cdp.send("Runtime.evaluate", {
        expression: `(async () => {
          const d = navigator.userAgentData
          let hi = null
          try {
            hi = d ? await d.getHighEntropyValues(["platform", "platformVersion", "architecture", "model", "bitness", "fullVersionList", "wow64"]) : null
          } catch {}
          return { ua: navigator.userAgent, hi, mobile: !!(d && d.mobile), brands: d ? d.brands : null, platform: d ? d.platform : "" }
        })()`,
        awaitPromise: true,
        returnByValue: true,
      })
      const override = buildUserAgentOverride(res?.result?.value || {})
      if (!override) return
      await cdp.send("Network.setUserAgentOverride", override)
    } catch {
      // Best effort: without it the page may hit a Cloudflare challenge, reported later.
    }
  }

  /**
   * Launch on the dedicated profile (after clearing orphans/stale locks); if that still
   * fails, fall back once to a throwaway profile so a stuck profile can't break requests.
   */
  async _launchWithFallback(bin, { signal } = {}) {
    const errors = []
    try {
      // Best effort: reap headless orphans from older versions that used the login profile.
      const legacy = findHeadlessChromiumPids(defaultChromiumProfileDir())
      if (legacy.length) await killPids(legacy)
    } catch {
      // ignore
    }
    try {
      const released = await releaseHeadlessProfile(this.profileDir)
      if (released.heldBy) {
        throw new Error(`in use by another running transport (pid ${released.heldBy})`)
      }
      return await this._spawnChromium(bin, this.profileDir, { signal })
    } catch (err) {
      if (signal?.aborted) throw err
      errors.push(`profile ${this.profileDir}: ${err?.message || err}`)
    }
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "arena-bridge-chromium-"))
    try {
      const launched = await this._spawnChromium(bin, tmpDir, { signal })
      launched.proc.once("exit", () => {
        try {
          fs.rmSync(tmpDir, { recursive: true, force: true })
        } catch {
          // ignore
        }
      })
      return launched
    } catch (err) {
      errors.push(`temporary profile: ${err?.message || err}`)
      try {
        fs.rmSync(tmpDir, { recursive: true, force: true })
      } catch {
        // ignore
      }
      throw new Error(`Could not start background Chromium (${bin}). ${errors.join(" | ")}`)
    }
  }

  async _spawnChromium(bin, profileDir, { signal, timeoutMs = this.startupTimeoutMs } = {}) {
    fs.mkdirSync(profileDir, { recursive: true, mode: 0o700 })
    try {
      fs.unlinkSync(path.join(profileDir, "DevToolsActivePort"))
    } catch {
      // not there
    }
    const args = [
      ...(this.headless ? ["--headless=new"] : []),
      // Port 0: Chromium picks a free port and reports it (no bind race).
      "--remote-debugging-port=0",
      "--remote-debugging-address=127.0.0.1",
      `--user-data-dir=${profileDir}`,
      "--no-first-run",
      "--no-default-browser-check",
      "--disable-blink-features=AutomationControlled",
      "--disable-background-timer-throttling",
      "--disable-renderer-backgrounding",
      "--disable-backgrounding-occluded-windows",
      ...this.extraArgs,
      "about:blank",
    ]
    if (process.platform === "linux" && process.getuid?.() === 0) {
      args.push("--no-sandbox")
    }

    const proc = spawn(bin, args, { stdio: ["ignore", "ignore", "pipe"], detached: false })
    trackChild(proc)
    let stderrTail = ""
    let stderrPort = 0
    proc.stderr?.on("data", (chunk) => {
      stderrTail = (stderrTail + chunk.toString("utf8")).slice(-4000)
      const m = stderrTail.match(/DevTools listening on ws:\/\/[^:/\s]+:(\d+)\//)
      if (m) stderrPort = Number(m[1])
    })
    let exited = null
    let spawnError = null
    proc.once("exit", (code, sig) => {
      exited = { code, sig }
    })
    proc.once("error", (err) => {
      spawnError = err
    })
    const tail = () => {
      const lines = stderrTail
        .split(/\r?\n/)
        .map((l) => l.trim())
        .filter((l) => l && !/^DevTools listening/.test(l))
      return lines.length ? ` Chromium said: ${lines.slice(-3).join(" / ").slice(0, 400)}` : ""
    }
    const kill = () => {
      try {
        proc.kill("SIGKILL")
      } catch {
        // ignore
      }
    }

    const deadline = Date.now() + timeoutMs
    let lastErr = null
    while (Date.now() < deadline) {
      if (signal?.aborted) {
        kill()
        throw new Error("Chromium startup aborted")
      }
      if (spawnError) throw new Error(`Failed to launch Chromium: ${spawnError.message}`)
      if (exited) {
        throw new Error(
          `Chromium exited during startup (code ${exited.code}${exited.sig ? `, ${exited.sig}` : ""}); the profile may be in use by another Chrome.${tail()}`,
        )
      }
      const port = stderrPort || readDevToolsActivePort(profileDir)
      if (port) {
        try {
          const resp = await fetch(`http://127.0.0.1:${port}/json/list`)
          if (resp.ok) {
            const targets = await resp.json()
            if (Array.isArray(targets)) return { proc, port, targets }
          }
        } catch (err) {
          lastErr = err
        }
      }
      await sleep(150)
    }
    kill()
    throw new Error(
      `Timed out after ${Math.round(timeoutMs / 1000)}s waiting for Chromium DevTools${lastErr ? ` (${lastErr.message})` : ""}.${tail()}`,
    )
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

  /**
   * An in-page fetch can't pass a Cloudflare challenge; only a page load can. Reloads the
   * arena.ai tab so Cloudflare re-runs its check (and issues a new clearance), then waits
   * for a ready page. Skipped while other responses are streaming, since the reload would
   * cut them off (they are proof the page is not blocked anyway). Resolves true if reloaded.
   */
  async recheckPage({ signal, timeoutMs = 20_000 } = {}) {
    const cdp = await this.ensureStarted({ signal })
    if (this.startedStreams.size > 0) return false
    this.recaptchaToken = ""
    this.recaptchaTokenAt = 0
    // A stale cf_clearance captured at login time is re-sent by syncAuthCookies and can
    // keep Cloudflare challenging this browser. Drop it before the page load so the
    // challenge can be solved again and a fresh clearance can be issued.
    const existing = await cdp.send("Network.getCookies", { urls: [this.origin] }).catch(() => ({ cookies: [] }))
    for (const cookie of existing?.cookies || []) {
      const name = String(cookie?.name || "")
      if (name === "cf_clearance" || name === "__cf_bm" || name === "_cfuvid" || name.startsWith("cf_chl_")) {
        await cdp
          .send("Network.deleteCookies", { name, domain: cookie.domain, path: cookie.path || "/" })
          .catch(() => {})
      }
    }
    await cdp.send("Page.navigate", { url: this.startUrl })
    await sleep(500)
    await this._waitForPageReady({ signal, timeoutMs })
    return true
  }

  /** The arena-auth session the browser's cookie jar holds right now ("" if none). */
  async readJarAuthToken({ signal } = {}) {
    const cdp = await this.ensureStarted({ signal })
    const res = await cdp.send("Network.getCookies", { urls: [this.origin] }).catch(() => ({ cookies: [] }))
    return combineSplitArenaCookies(res?.cookies || []).token || ""
  }

  /**
   * Puts `token`'s cookies in the browser and returns the token now in effect. When the jar
   * already holds a later token of the same login session (arena.ai refreshed it here),
   * that one is kept and returned: writing the older one back would replay a retired
   * refresh token, and Supabase revokes the whole session for that.
   */
  async syncAuthCookies(token, extraCookies = {}, { signal } = {}) {
    const cleanToken = String(token || "").trim()
    const cdp = await this.ensureStarted({ signal })
    if (cleanToken && cleanToken === this.lastSyncedToken) return cleanToken

    const existing = await cdp.send("Network.getCookies", { urls: [this.origin] }).catch(() => ({ cookies: [] }))
    const jarToken = combineSplitArenaCookies(existing?.cookies || []).token || ""
    if (jarToken && isFresherSameSession(cleanToken, jarToken)) {
      this.lastSyncedToken = jarToken
      return jarToken
    }

    // Clear stale arena-auth-prod-v1 chunks so old chunks cannot corrupt the session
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
    this.authCookiesStale = true
    return cleanToken
  }

  /**
   * Every account shares this one browser and its one cookie jar. Holding the lock from
   * setting an account's cookies until its response headers arrive (the request has left
   * with those cookies by then) keeps a second account from swapping the cookies under a
   * request in flight. Response bodies still stream concurrently.
   */
  _acquireAuthLock() {
    const prev = this._authLock || Promise.resolve()
    let release
    const held = new Promise((resolve) => {
      release = resolve
    })
    this._authLock = prev.then(() => held)
    return prev.then(() => release)
  }

  /**
   * Puts the account's cookies in the browser and, when they changed, reloads the
   * arena.ai tab so it holds a signed-in page (and a fresh reCAPTCHA state) before a
   * token is minted and a request is sent.
   */
  async ensureAuthPage(token, extraCookies = {}, { signal } = {}) {
    const effective = await this.syncAuthCookies(token, extraCookies, { signal })
    if (this.authCookiesStale) {
      this.authCookiesStale = false
      if (typeof this.recheckPage === "function") {
        await this.recheckPage({ signal }).catch(() => false)
      }
    }
    return effective
  }

  /**
   * `onTokenRotated(newToken)` is called when the account's session token changed in the
   * browser (arena.ai refreshed it), so the caller can store it in place of the old one.
   */
  async fetchWithAuth(url, init = {}, { token, extraCookies = {}, onTokenRotated } = {}) {
    const stored = String(token || "").trim()
    let rotated = ""
    let response
    const release = await this._acquireAuthLock()
    try {
      let effective = await this.ensureAuthPage(stored, extraCookies, { signal: init.signal })
      response = await this.fetch(url, init)
      // Response headers are in, so any Set-Cookie refresh has landed in the jar; read it
      // while still holding the lock, before another account's cookies replace it.
      const after = await this.readJarAuthToken({ signal: init.signal }).catch(() => "")
      if (after && isFresherSameSession(effective, after)) {
        this.lastSyncedToken = after
        effective = after
      }
      if (effective && effective !== stored) rotated = effective
    } finally {
      release()
    }
    if (rotated && typeof onTokenRotated === "function") {
      try {
        await onTokenRotated(rotated)
      } catch {
        // Persisting is best effort; the request itself already succeeded.
      }
    }
    return response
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
        const deadline = Date.now() + 60000;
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

      let lastError = null
      for (let attempt = 0; attempt < 2; attempt += 1) {
        const evalRes = await this._evaluate(
          { expression: expr, awaitPromise: true, returnByValue: true },
          { signal },
        )
        if (evalRes?.exceptionDetails) {
          const detail =
            evalRes.exceptionDetails.exception?.description ||
            evalRes.exceptionDetails.text ||
            "reCAPTCHA execution failed"
          lastError = new Error(detail)
          // A page that is still reloading after a Cloudflare check can miss the
          // reCAPTCHA script entirely. Reload once and try to mint again.
          if (attempt === 0 && /grecaptcha\.enterprise not loaded/.test(detail)) {
            await this.recheckPage({ signal }).catch(() => false)
            continue
          }
          throw lastError
        }
        const token = String(evalRes?.result?.value || "").trim()
        if (!token) throw new Error("Empty reCAPTCHA v3 token returned from arena.ai page")
        this.recaptchaToken = token
        this.recaptchaTokenAt = Date.now()
        return token
      }
      throw lastError || new Error("reCAPTCHA execution failed")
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

/** Deletes every arena.ai cookie in the browser `cdp` is attached to. Returns how many. */
export async function clearArenaCookies(cdp, origin = ARENA_ORIGIN) {
  const res = await cdp.send("Network.getCookies", { urls: [origin] }).catch(() => ({ cookies: [] }))
  let removed = 0
  for (const c of res?.cookies || []) {
    await cdp
      .send("Network.deleteCookies", { name: c.name, domain: c.domain, path: c.path || "/" })
      .then(() => {
        removed += 1
      })
      .catch(() => {})
  }
  return removed
}

/**
 * Launches a visible Chromium window with a dedicated login profile so the user can
 * sign in to arena.ai via Google / GitHub / Email, then captures the complete chunked
 * `arena-auth-prod-v1` cookie and closes the window.
 */
/** The login window has its own profile; closing the background transport would only
 *  kill in-flight requests of other accounts when adding one more account. */
export function shouldCloseSharedTransportForLogin(profileDir) {
  return profileDir === defaultHeadlessProfileDir()
}

export async function interactiveBrowserLogin({
  binaryPath,
  profileDir = defaultChromiumProfileDir(),
  origin = ARENA_ORIGIN,
  timeoutMs = 5 * 60 * 1000,
  signal,
  closeSharedTransport = closeSharedChromiumTransport,
} = {}) {
  const bin = binaryPath || findChromiumBinary()
  if (!bin) {
    throw new Error(
      "No Chromium/Chrome/Edge/Brave binary found. Install Chrome or set ARENA_CHROMIUM_BIN.",
    )
  }
  // Only close the shared transport when the caller deliberately points the login
  // window at the transport profile. The normal login profile is separate, so adding a
  // second account must not interrupt requests already running for the first one.
  if (shouldCloseSharedTransportForLogin(profileDir)) closeSharedTransport()
  try {
    const orphans = findHeadlessChromiumPids(profileDir)
    if (orphans.length) await killPids(orphans)
  } catch {
    // ignore
  }

  fs.mkdirSync(profileDir, { recursive: true, mode: 0o700 })
  const port = await getFreePort()
  const args = [
    `--remote-debugging-port=${port}`,
    `--user-data-dir=${profileDir}`,
    "--no-first-run",
    "--no-default-browser-check",
    "--disable-blink-features=AutomationControlled",
    // Opened blank: arena.ai is loaded only after its cookies are cleared, so the
    // window never picks up (or refreshes) a previously signed-in account.
    "about:blank",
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
    // This login profile keeps cookies between logins. Without clearing them, "add another
    // account" would capture the account that signed in last time instead of a new one.
    await clearArenaCookies(cdp, origin)
    await cdp.send("Page.navigate", { url: `${String(origin).replace(/\/+$/, "")}/?mode=direct` })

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
    // Close the dedicated login window through CDP instead of terminating the process.
    // SIGTERM on Windows makes Chrome think it crashed, which leaves a "Restore pages?"
    // bubble in this profile on the next login.
    if (proc.exitCode === null) {
      let closed = false
      try {
        const version = await (await fetch(`http://127.0.0.1:${port}/json/version`)).json()
        if (version?.webSocketDebuggerUrl) {
          const browser = new CdpSession(version.webSocketDebuggerUrl)
          await browser.connect()
          await browser.send("Browser.close")
          browser.close()
          closed = true
        }
      } catch {
        // fall through to the process kill below
      }
      await new Promise((r) => setTimeout(r, 300))
      if (!closed && proc.exitCode === null) {
        try {
          proc.kill("SIGTERM")
        } catch {
          // ignore
        }
      }
    }
  }
}
