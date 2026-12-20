import crypto from "node:crypto"

const OPEN_TAG = "<client_tool_call>"
const CLOSE_TAG = "</client_tool_call>"
const KNOWN_TAGS = ["client_tool_call"]
const MAX_HOLD_LEN = 4096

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
  const list = normalizeTools(tools)
  if (list.length === 0) return ""

  const lines = [
    "<client_tools>",
    "You have access to the following client tools. When you need to call a tool, emit a JSON object inside <client_tool_call>...</client_tool_call> with keys `name` and `arguments` (an object). Do not wrap tool calls in markdown code fences.",
    'Example: <client_tool_call>{"name":"get_weather","arguments":{"city":"Tokyo"}}</client_tool_call>',
    "",
  ]

  if (toolChoice) {
    if (typeof toolChoice === "string" && toolChoice === "required") {
      lines.push("Rule: You MUST call at least one tool in this response.")
    } else if (typeof toolChoice === "object") {
      const kind = String(toolChoice.type || "")
      const forcedName = toolChoice.name || toolChoice.function?.name
      if ((kind === "tool" || kind === "function") && forcedName) {
        lines.push(`Rule: Call the tool \`${forcedName}\` in this response.`)
      } else if (kind === "any" || kind === "required") {
        lines.push("Rule: You MUST call at least one tool in this response.")
      }
    }
  }

  for (const t of list) {
    const desc = t.description ? ` — ${t.description.slice(0, 300)}` : ""
    const schemaJson = JSON.stringify(t.schema || {})
    lines.push(`- ${t.name}${desc}`)
    lines.push(`  schema: ${schemaJson}`)
  }
  lines.push(
    "",
    "You are running as an agent inside the user's client (for example Codex, Claude Code or OpenCode), not as a web chat assistant.",
    "These tools really execute on the user's machine and their results come back to you in the next turn.",
    "Whenever the task needs an action (run a command, read, search or edit files, update a plan…), call the matching tool instead of describing the steps or telling the user to do it themselves.",
  )
  lines.push("</client_tools>")
  return lines.join("\n")
}

/**
 * Short reminder placed after the conversation, right where the model starts answering.
 * Agent clients such as Codex send very long system prompts; a single tool section buried
 * at their end is easy to lose, and the model then answers like a chat bot.
 */
export function buildToolReminder(tools) {
  const names = normalizeTools(tools).map((t) => t.name)
  if (names.length === 0) return ""
  return (
    `[Reminder] To act, reply with one or more <client_tool_call>{"name":"…","arguments":{…}}</client_tool_call> blocks ` +
    `(available: ${names.slice(0, 40).join(", ")}${names.length > 40 ? ", …" : ""}). ` +
    "Do not just explain what you would do; once the task is done, answer normally without a tool call."
  )
}

function parseCallPayload(rawBody, allowedNames) {
  const text = String(rawBody || "").trim()
  if (!text) return null
  try {
    const parsed = JSON.parse(text)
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
  let inCall = false

  function push(delta) {
    if (!delta) return []
    buffer += String(delta)
    const out = []

    while (buffer.length > 0) {
      if (!inCall) {
        const openIdx = buffer.indexOf(OPEN_TAG)
        if (openIdx !== -1) {
          if (openIdx > 0) {
            out.push({ type: "text", text: buffer.slice(0, openIdx) })
          }
          buffer = buffer.slice(openIdx + OPEN_TAG.length)
          inCall = true
          continue
        }

        // Check if buffer ends with a partial `<...` that can still become `<client_tool_call>`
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
        const closeIdx = buffer.indexOf(CLOSE_TAG)
        if (closeIdx !== -1) {
          const body = buffer.slice(0, closeIdx)
          buffer = buffer.slice(closeIdx + CLOSE_TAG.length)
          inCall = false
          const call = parseCallPayload(body, allowedSet)
          if (call) {
            out.push({ type: "tool_call", call })
          } else {
            out.push({ type: "text", text: `${OPEN_TAG}${body}${CLOSE_TAG}` })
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
    const remaining = inCall ? `${OPEN_TAG}${buffer}` : buffer
    buffer = ""
    inCall = false
    return remaining ? [{ type: "text", text: remaining }] : []
  }

  return { push, flush }
}
