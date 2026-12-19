import crypto from "node:crypto"

const TAG_PAIRS = [
  { open: "<client_tool_call>", close: "</client_tool_call>", name: "client_tool_call" },
  { open: "<tool_call>", close: "</tool_call>", name: "tool_call" },
  { open: "<function_call>", close: "</function_call>", name: "function_call" },
]
const KNOWN_TAGS = TAG_PAIRS.map((t) => t.name)
const MAX_HOLD_LEN = 4096
const MAX_TOOL_DESCRIPTION_CHARS = 12000

function normalizeToolDef(tool) {
  if (!tool || typeof tool !== "object") return null
  // OpenAI shape: { type: "function", function: { name, description, parameters } }
  if (tool.type === "function" && tool.function && typeof tool.function === "object") {
    const name = String(tool.function.name || "").trim()
    if (!name) return null
    return {
      name,
      description: String(tool.function.description || "").trim(),
      schema: tool.function.parameters || {},
    }
  }
  // Anthropic shape: { name, description, input_schema }
  const name = String(tool.name || "").trim()
  if (!name) return null
  return {
    name,
    description: String(tool.description || "").trim(),
    schema: tool.input_schema || tool.parameters || {},
  }
}

export function normalizeTools(tools) {
  if (!Array.isArray(tools)) return []
  return tools.map(normalizeToolDef).filter(Boolean)
}

export function buildToolPromptSection(tools, toolChoice) {
  if (typeof toolChoice === "string" && toolChoice.trim().toLowerCase() === "none") return ""
  const list = normalizeTools(tools)
  if (list.length === 0) return ""

  const lines = [
    "<client_tools>",
    "The following client tools ARE available to you in this session. Use them whenever they help complete the user's request. Never claim a listed tool is unavailable or that you do not have access to it.",
    "To call one or more tools, emit each call as a JSON object inside <client_tool_call>...</client_tool_call> with keys `name` and `arguments` (an object matching the schema below). Do not wrap tool calls in markdown code fences. Emit several <client_tool_call> blocks in one reply to call multiple tools.",
    'Example: <client_tool_call>{"name":"get_weather","arguments":{"city":"Tokyo"}}</client_tool_call>',
    "",
  ]

  if (toolChoice) {
    if (typeof toolChoice === "string" && (toolChoice === "required" || toolChoice === "any")) {
      lines.push("Rule: You MUST call at least one tool in this response.")
    } else if (typeof toolChoice === "object") {
      const kind = String(toolChoice.type || "")
      const forcedName = toolChoice.name || toolChoice.function?.name
      if ((kind === "tool" || kind === "function") && forcedName) {
        lines.push(`Rule: You MUST call the tool \`${forcedName}\` in this response, and no other tool.`)
      } else if (kind === "any" || kind === "required") {
        lines.push("Rule: You MUST call at least one tool in this response.")
      }
    }
  }

  for (const t of list) {
    const rawDesc = String(t.description || "")
    const desc =
      rawDesc.length > MAX_TOOL_DESCRIPTION_CHARS
        ? `${rawDesc.slice(0, MAX_TOOL_DESCRIPTION_CHARS)}\n…(description truncated)`
        : rawDesc
    const schemaJson = JSON.stringify(t.schema || {})
    lines.push(`- ${t.name}${desc ? ` — ${desc}` : ""}`)
    lines.push(`  schema: ${schemaJson}`)
  }
  lines.push("</client_tools>")
  return lines.join("\n")
}

function parseJsonLoose(text) {
  try {
    return JSON.parse(text)
  } catch {
    const start = text.indexOf("{")
    const end = text.lastIndexOf("}")
    if (start !== -1 && end > start) {
      try {
        return JSON.parse(text.slice(start, end + 1))
      } catch {
        return null
      }
    }
    return null
  }
}

function parseCallPayload(rawBody, allowedNames) {
  let text = String(rawBody || "").trim()
  if (!text) return null
  text = text.replace(/^```(?:json)?\s*/i, "").replace(/\s*```$/, "").trim()
  try {
    const parsed = parseJsonLoose(text)
    if (!parsed || typeof parsed !== "object") return null
    const name = String(parsed.name || parsed.tool || "").trim()
    if (!name) return null
    if (allowedNames && allowedNames.size > 0 && !allowedNames.has(name)) {
      // Allow case/underscore-insensitive recovery
      const norm = name.replace(/_/g, "").toLowerCase()
      const matched = [...allowedNames].find((n) => n.replace(/_/g, "").toLowerCase() === norm)
      if (!matched) return null
      return {
        id: `call_${crypto.randomBytes(8).toString("hex")}`,
        name: matched,
        arguments: parsed.arguments && typeof parsed.arguments === "object" ? parsed.arguments : parsed.input || {},
      }
    }
    let args = parsed.arguments ?? parsed.input ?? {}
    if (typeof args === "string") {
      try {
        args = JSON.parse(args)
      } catch {
        args = {}
      }
    }
    return {
      id: `call_${crypto.randomBytes(8).toString("hex")}`,
      name,
      arguments: args && typeof args === "object" ? args : {},
    }
  } catch {
    return null
  }
}

/**
 * Checks whether a trailing `<...` (with no `>` yet) can still become `<client_tool_call>`.
 * Flushes plain expressions like `a < b` immediately.
 */
function canStillBecomeOpenTag(tail) {
  if (!tail || tail.length > MAX_HOLD_LEN) return false
  const nameMatch = /^[A-Za-z_]*/.exec(tail)
  const name = (nameMatch ? nameMatch[0] : "").toLowerCase()
  const rest = tail.slice(name.length)
  if (rest === "") {
    return KNOWN_TAGS.some((t) => t.startsWith(name))
  }
  return /^\s/.test(rest) && KNOWN_TAGS.includes(name)
}

/**
 * Stateful streaming splitter for `<client_tool_call>...</client_tool_call>` blocks.
 * Safely handles opening/closing tags split across arbitrary chunk boundaries.
 */
export function createToolCallSplitter(allowedToolNames = []) {
  const allowedSet = new Set(allowedToolNames || [])
  let buffer = ""
  let activePair = null

  function push(delta) {
    if (!delta) return []
    buffer += String(delta)
    const out = []

    while (buffer.length > 0) {
      if (!activePair) {
        let openIdx = -1
        let openPair = null
        for (const pair of TAG_PAIRS) {
          const idx = buffer.indexOf(pair.open)
          if (idx !== -1 && (openIdx === -1 || idx < openIdx)) {
            openIdx = idx
            openPair = pair
          }
        }
        if (openPair) {
          if (openIdx > 0) {
            out.push({ type: "text", text: buffer.slice(0, openIdx) })
          }
          buffer = buffer.slice(openIdx + openPair.open.length)
          activePair = openPair
          continue
        }

        // Check if buffer ends with a partial `<...` that can still become a known open tag
        const lastLt = buffer.lastIndexOf("<")
        if (lastLt !== -1) {
          const tail = buffer.slice(lastLt + 1)
          if (!tail.includes(">") && canStillBecomeOpenTag(tail)) {
            if (lastLt > 0) {
              out.push({ type: "text", text: buffer.slice(0, lastLt) })
              buffer = buffer.slice(lastLt)
            }
            break
          }
        }

        out.push({ type: "text", text: buffer })
        buffer = ""
        break
      } else {
        const closeIdx = buffer.indexOf(activePair.close)
        if (closeIdx !== -1) {
          const body = buffer.slice(0, closeIdx)
          buffer = buffer.slice(closeIdx + activePair.close.length)
          const pair = activePair
          activePair = null
          const call = parseCallPayload(body, allowedSet)
          if (call) {
            out.push({ type: "tool_call", call })
          } else {
            out.push({ type: "text", text: `${pair.open}${body}${pair.close}` })
          }
          continue
        }
        // Wait for more chunks until closing tag arrives
        break
      }
    }

    return out
  }

  function flush() {
    if (!buffer) return []
    const remaining = activePair ? `${activePair.open}${buffer}` : buffer
    buffer = ""
    activePair = null
    return remaining ? [{ type: "text", text: remaining }] : []
  }

  return { push, flush }
}
