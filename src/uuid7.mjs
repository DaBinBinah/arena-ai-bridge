import crypto from "node:crypto"

export const DEFAULT_BID_DODGE_TURNS = 80
export const MAX_BID_DODGE_TURNS = 150
export const DIRECT_BATTLE_THRESHOLD = 0.1
export const DEFAULT_BID_DODGE_BUDGET_MS = 2000
export const DEFAULT_BID_DODGE_MAX_CANDIDATES = 50_000
const BID_DODGE_MEASURE_CAP = 500

let lastTimestampMs = 0

/**
 * Generates a monotonic RFC 9562 UUIDv7 string.
 */
export function uuid7() {
  let ts = Date.now()
  if (ts < lastTimestampMs) ts = lastTimestampMs
  lastTimestampMs = ts

  const rand = crypto.randomBytes(10)
  const bytes = Buffer.alloc(16)
  // 48-bit big-endian Unix timestamp in ms
  bytes[0] = Math.floor(ts / 0x10000000000) & 0xff
  bytes[1] = Math.floor(ts / 0x100000000) & 0xff
  bytes[2] = (ts >>> 24) & 0xff
  bytes[3] = (ts >>> 16) & 0xff
  bytes[4] = (ts >>> 8) & 0xff
  bytes[5] = ts & 0xff

  // version 7 (0111) + 12 bits rand_a
  bytes[6] = 0x70 | (rand[0] & 0x0f)
  bytes[7] = rand[1]

  // variant 10xx + 62 bits rand_b
  bytes[8] = 0x80 | (rand[2] & 0x3f)
  rand.copy(bytes, 9, 3, 10)

  const hex = bytes.toString("hex")
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`
}

/**
 * Counts how many consecutive follow-up turns (n=2..maxTurns+1) avoid Arena's
 * deterministic `direct-battle` blind battle roll (< threshold).
 * Mirrors Arena's `seedrandom` (ARC4) PRNG seeded with the conversation UUIDv7.
 */
export function countSafeDirectBattleTurns(
  sessionId,
  { maxTurns = DEFAULT_BID_DODGE_TURNS, threshold = DIRECT_BATTLE_THRESHOLD } = {},
) {
  const seed = String(sessionId || "")
  const key = Buffer.from(seed, "utf8")
  const keyLen = key.length || 1
  const state = new Uint8Array(256)
  for (let i = 0; i < 256; i++) state[i] = i

  let j = 0
  for (let i = 0; i < 256; i++) {
    const t = state[i]
    const k = key.length ? key[i % keyLen] : 0
    j = (j + k + t) & 255
    state[i] = state[j]
    state[j] = t
  }

  let ii = 0
  let jj = 0
  const take = () => {
    ii = (ii + 1) & 255
    const t = state[ii]
    jj = (jj + t) & 255
    state[ii] = state[jj]
    state[jj] = t
    return state[(state[ii] + t) & 255]
  }

  // Discard initial 256 ARC4 bytes (seedrandom RC4-drop[256])
  for (let k = 0; k < 256; k++) take()

  // Discard the first two uniform draws (turn 0 & turn 1)
  const twoPow44 = 2 ** 44
  for (let d = 0; d < 2; d++) {
    let n = 0
    for (let b = 0; b < 6; b++) n = n * 256 + take()
    while (n < twoPow44) n = n * 256 + take()
    take()
  }

  // Compare 56-bit draws against threshold * 2^56 using BigInt for exactness
  const twoPow56 = 1n << 56n
  const scaledThreshold = BigInt(Math.floor(Number(threshold) * Number(twoPow56)))
  let safe = 0
  for (let turn = 0; turn < maxTurns; turn++) {
    let value = 0n
    for (let b = 0; b < 7; b++) {
      value = (value << 8n) | BigInt(take())
    }
    if (value < scaledThreshold) break
    safe += 1
  }
  return safe
}

/**
 * Picks a UUIDv7 session ID that avoids `direct-battle` random blind battles for
 * at least `targetTurns` consecutive follow-up turns within `budgetMs`.
 */
export function pickDirectBattleSafeSessionId({
  targetTurns = DEFAULT_BID_DODGE_TURNS,
  threshold = DIRECT_BATTLE_THRESHOLD,
  budgetMs = DEFAULT_BID_DODGE_BUDGET_MS,
  maxCandidates = DEFAULT_BID_DODGE_MAX_CANDIDATES,
} = {}) {
  const clampedTarget = Math.max(0, Math.min(Number(targetTurns) || 0, MAX_BID_DODGE_TURNS))
  const startedAt = Date.now()

  if (clampedTarget <= 0) {
    const id = uuid7()
    return {
      sessionId: id,
      targetTurns: 0,
      safeTurns: 0,
      candidates: 0,
      elapsedMs: Date.now() - startedAt,
      hitTarget: false,
    }
  }

  let bestId = ""
  let bestSafe = -1
  let candidates = 0
  const limit = Math.max(1, Number(maxCandidates) || DEFAULT_BID_DODGE_MAX_CANDIDATES)
  const budget = Math.max(0, Number(budgetMs) || DEFAULT_BID_DODGE_BUDGET_MS)

  while (candidates < limit && Date.now() - startedAt < budget) {
    const cand = uuid7()
    const safe = countSafeDirectBattleTurns(cand, { maxTurns: clampedTarget, threshold })
    candidates += 1
    if (safe >= clampedTarget) {
      bestId = cand
      bestSafe = countSafeDirectBattleTurns(cand, { maxTurns: BID_DODGE_MEASURE_CAP, threshold })
      break
    }
    if (safe > bestSafe) {
      bestSafe = safe
      bestId = cand
    }
  }

  if (!bestId) {
    bestId = uuid7()
    bestSafe = 0
  }

  return {
    sessionId: bestId,
    targetTurns: clampedTarget,
    safeTurns: Math.max(0, bestSafe),
    candidates,
    elapsedMs: Date.now() - startedAt,
    hitTarget: bestSafe >= clampedTarget,
  }
}
