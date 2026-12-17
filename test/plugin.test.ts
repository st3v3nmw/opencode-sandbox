import { describe, expect, test } from "bun:test"
import { mkdtempSync, realpathSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import plugin from "../src/index.ts"
import { GUARDED } from "../src/guard.ts"
import { createSandbox } from "../src/wrapper.ts"

const dir = realpathSync(mkdtempSync(join(tmpdir(), "sandbox-plugin-")))
const works = (process.platform === "darwin" || process.platform === "linux") && createSandbox({ entries: [], dir }).probe() === undefined

type Tool = { execute: (input: unknown, context?: unknown) => Promise<unknown> }

async function load(options: Record<string, unknown>, given: Record<string, Tool> = {}, data = join(dir, String(Math.random()).slice(2))) {
  const tools: Record<string, Tool> = { ...Object.fromEntries(GUARDED.map((id) => [id, { execute: async () => {} }])), ...given }
  const shellHooks: ((event: { shell: string }) => void)[] = []
  const hooked: string[] = []
  const ctx = {
    options: { dataDir: data, ...options },
    location: { directory: dir, project: { id: "p" } },
    tool: {
      transform: async (callback: (editor: unknown) => void) => {
        callback({ add: () => {}, get: (id: string) => tools[id], update: (id: string, update: (tool: unknown) => void) => tools[id] && update(tools[id]) })
        hooked.push("tool")
        return { dispose: async () => {} }
      },
    },
    shell: { hook: async (_: string, cb: (event: { shell: string }) => void) => (shellHooks.push(cb), { dispose: async () => {} }) },
  }
  const dispose = (await plugin.setup(ctx as never)) as () => Promise<void>
  return { shellHooks, hooked, data, dispose }
}

describe("the plugin", () => {
  test("warns about an option it does not have, naming it, and starts anyway", async () => {
    const warnings: string[] = []
    const warn = console.warn
    console.warn = (message: string) => void warnings.push(message)
    try {
      const { dispose } = await load({ judge: { provider: "openrouter", model: "a/b" }, enabled: true })
      await dispose()
    } finally {
      console.warn = warn
    }
    expect(warnings).toEqual(
      expect.arrayContaining([
        expect.stringContaining("opencode-sandbox: options.judge is not an option and is ignored (the permission judge was removed"),
        expect.stringContaining("opencode-sandbox: options.enabled is not an option and is ignored"),
      ]),
    )
  })

  test.skipIf(!works)("on, a file tool call that reaches a protected path is refused", async () => {
    const secret = join(dir, "secret.txt")
    const ran: unknown[] = []
    const read: Tool = { execute: async (input: unknown, _context?: unknown) => void ran.push(input) }
    await load({ filesystem: { [secret]: "deny" } }, { read })
    await expect(read.execute({ path: secret }, { sessionID: "ses_1" })).rejects.toThrow("is blocked by the sandbox policy")
    await read.execute({ path: join(dir, "other.txt") }, { sessionID: "ses_1" })
    expect(ran).toEqual([{ path: join(dir, "other.txt") }])
  })

  test.skipIf(!works)("on, a webfetch is held to the network policy: an open network lets it through, and a denied one refuses it", async () => {
    const fetched: unknown[] = []
    const webfetch: Tool = { execute: async (input: unknown) => void fetched.push(input) }
    await load({ network: "deny" }, { webfetch })
    await expect(webfetch.execute({ url: "http://169.254.169.254/latest/meta-data" }, { sessionID: "ses_2" })).rejects.toThrow("webfetch blocked")
    expect(fetched).toEqual([])
    const open: Tool = { execute: async (input: unknown) => void fetched.push(input) }
    await load({}, { webfetch: open })
    await open.execute({ url: "https://example.com/" }, { sessionID: "ses_3" })
    expect(fetched).toEqual([{ url: "https://example.com/" }])
  })

  test.skipIf(!works)("on, shell commands are wrapped", async () => {
    const { shellHooks } = await load({})
    const event = { shell: "/bin/zsh" }
    shellHooks[0]!(event)
    expect(event.shell).not.toBe("/bin/zsh")
  })
})
