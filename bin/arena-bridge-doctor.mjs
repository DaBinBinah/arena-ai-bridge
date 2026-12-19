#!/usr/bin/env node
import fs from "node:fs"
import path from "node:path"
import { ARENA_ORIGIN, defaultStateDir, extractAccountId, extractAuthExpiryMs } from "../src/arena-auth.mjs"
import { createModelCatalog } from "../src/arena-models.mjs"
import { findChromiumBinary } from "../src/chromium-fetch.mjs"

async function main() {
  console.log("Arena Bridge Doctor")
  console.log("-------------------")
  console.log(`Runtime: ${typeof Bun !== "undefined" ? `Bun ${Bun.version}` : `Node ${process.version}`}`)
  console.log(`Platform: ${process.platform} (${process.arch})`)

  const chromiumBin = findChromiumBinary()
  console.log(`Chromium binary: ${chromiumBin || "NOT FOUND (set ARENA_CHROMIUM_BIN or install Chrome/Edge)"}`)

  const credsPath = path.join(defaultStateDir(), "credentials.json")
  if (fs.existsSync(credsPath)) {
    try {
      const creds = JSON.parse(fs.readFileSync(credsPath, "utf8"))
      const account = creds.accountId || extractAccountId(creds.token) || "unknown"
      const exp = creds.expiresAt || extractAuthExpiryMs(creds.token)
      const expStr = exp ? new Date(exp).toISOString() : "unknown"
      console.log(`Saved CLI session: yes (account=${account}, expires=${expStr})`)
    } catch {
      console.log("Saved CLI session: unreadable JSON")
    }
  } else {
    console.log("Saved CLI session: none (Magpie stores credentials inside Magpie auth store)")
  }

  try {
    const catalog = createModelCatalog({ origin: ARENA_ORIGIN })
    const models = await catalog.refresh({ force: true })
    console.log(`Live model catalog (${ARENA_ORIGIN}/nextjs-api/model-catalog): OK (${models.length} models)`)
  } catch (err) {
    console.log(`Live model catalog: FAILED (${err?.message || err})`)
  }
}

main().catch((err) => {
  console.error(err?.message || err)
  process.exit(1)
})
