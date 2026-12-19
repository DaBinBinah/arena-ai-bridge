import { createArenaProviderHooks } from "./src/provider.mjs"

/**
 * Magpie / OpenCode provider plugin entrypoint.
 * Only function exports are exposed here so OpenCode 1.x and Magpie can load
 * the plugin cleanly without rejecting non-function top-level exports.
 */
export const ArenaBridgePlugin = async (input = {}, options = {}) => {
  return createArenaProviderHooks(input, options)
}
