import { Plugin } from "@opencode/plugin"
import { createWriter, prune, type SandboxEntry } from "./audit/audit.ts"
import { parseOptions, type Settings } from "./options.ts"
import { startSandbox } from "./sandbox/setup.ts"
import { removeSnapshot } from "./sandbox/snapshot.ts"

export default Plugin.define({
  id: "sandbox",
  async setup(ctx) {
    let settings: Settings
    try {
      settings = parseOptions(ctx.options, ctx.location.directory)
    } catch (error) {
      throw new Error(`opencode-sandbox: ${error instanceof Error ? error.message : String(error)}`)
    }
    const { dataDir, auditLog } = settings

    let audit: ((entry: SandboxEntry) => void) | undefined
    if (auditLog.enabled) {
      prune(dataDir)
      const write = createWriter(dataDir)
      audit = (entry) => write({ ...entry, directory: ctx.location.directory, by: "sandbox" })
    }

    if (!settings.enabled) {
      removeSnapshot(dataDir, ctx.location.directory)
      return async () => {}
    }

    const sandbox = await startSandbox(ctx as never, settings, {
      refused: (tool, hit, sessionID) => audit?.({ time: Date.now(), sessionID, action: tool, resources: [hit], effect: "deny" }),
      onNetwork: ({ effect, host, port, reason }) =>
        audit?.({ time: Date.now(), sessionID: "", action: "network", resources: [`${host}:${port}`], effect, ...(reason ? { why: reason } : {}) }),
    })

    return async () => {
      await Promise.all(sandbox.registrations.map((r) => r.dispose()))
    }
  },
})
