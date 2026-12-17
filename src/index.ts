import { Plugin } from "@opencode/plugin"
import { parseOptions, type Settings } from "./options.ts"
import { startSandbox } from "./setup.ts"

export default Plugin.define({
  id: "sandbox",
  async setup(ctx) {
    let settings: Settings
    try {
      settings = parseOptions(ctx.options, ctx.location.directory, (message) => console.warn(`opencode-sandbox: ${message}`))
    } catch (error) {
      throw new Error(`opencode-sandbox: ${error instanceof Error ? error.message : String(error)}`)
    }

    const sandbox = await startSandbox(ctx as never, settings)

    return async () => {
      await Promise.all(sandbox.registrations.map((r) => r.dispose()))
    }
  },
})
