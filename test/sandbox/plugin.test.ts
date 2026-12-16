import { describe, expect, test } from "bun:test"
import { mkdtempSync, realpathSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { readEntries } from "../../src/audit/audit.ts"
import plugin from "../../src/index.ts"
import { GUARDED } from "../../src/sandbox/guard.ts"
import { readSnapshots, writeSnapshot } from "../../src/sandbox/snapshot.ts"
import { createSandbox } from "../../src/sandbox/wrapper.ts"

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
  test("is off unless enabled: shell commands are left alone, and a stale snapshot for the project is cleared", async () => {
    const data = join(dir, String(Math.random()).slice(2))
    writeSnapshot(data, { project: dir, time: 1, active: true, entries: [] })
    const { shellHooks, hooked, dispose } = await load({}, {}, data)
    expect(shellHooks).toEqual([])
    expect(hooked).toEqual([])
    expect(readSnapshots(data)).toEqual([])
    await dispose()
  })

  test("refuses an option from the days of the permission judge, naming it and saying what replaced it", async () => {
    await expect(load({ judge: { provider: "openrouter", model: "a/b" } })).rejects.toThrow("opencode-sandbox: options.judge is not an option (the permission judge was removed")
    await expect(load({ sandbox: { enabled: true } })).rejects.toThrow("options.sandbox is not an option")
  })

  test.skipIf(!works)("on, a file tool call that reaches a protected path is refused and logged, in its session", async () => {
    const secret = join(dir, "secret.txt")
    const ran: unknown[] = []
    const read: Tool = { execute: async (input: unknown, _context?: unknown) => void ran.push(input) }
    const { data } = await load({ enabled: true, filesystem: { [secret]: "deny" } }, { read })
    await expect(read.execute({ path: secret }, { sessionID: "ses_1" })).rejects.toThrow("is protected")
    await read.execute({ path: join(dir, "other.txt") }, { sessionID: "ses_1" })
    expect(ran).toEqual([{ path: join(dir, "other.txt") }])
    expect(readEntries(data)).toMatchObject([{ by: "sandbox", action: "read", resources: [secret], effect: "deny", sessionID: "ses_1", directory: dir }])
  })

  test.skipIf(!works)("on, a webfetch of a private address is refused and logged, whatever the network is", async () => {
    const fetched: unknown[] = []
    const webfetch: Tool = { execute: async (input: unknown) => void fetched.push(input) }
    const { data } = await load({ enabled: true }, { webfetch })
    await expect(webfetch.execute({ url: "http://169.254.169.254/latest/meta-data" }, { sessionID: "ses_2" })).rejects.toThrow("webfetch blocked")
    expect(fetched).toEqual([])
    expect(readEntries(data)).toMatchObject([{ by: "sandbox", action: "webfetch", resources: ["http://169.254.169.254/latest/meta-data"], effect: "deny", sessionID: "ses_2" }])
  })

  test.skipIf(!works)("on, shell commands are wrapped", async () => {
    const { shellHooks } = await load({ enabled: true })
    const event = { shell: "/bin/zsh" }
    shellHooks[0]!(event)
    expect(event.shell).not.toBe("/bin/zsh")
  })

  test.skipIf(!works)("with the audit log off, nothing is written", async () => {
    const secret = join(dir, "secret.txt")
    const read: Tool = { execute: async () => {} }
    const { data } = await load({ enabled: true, auditLog: { enabled: false }, filesystem: { [secret]: "deny" } }, { read })
    await expect(read.execute({ path: secret }, { sessionID: "s" })).rejects.toThrow("is protected")
    expect(readEntries(data)).toEqual([])
  })
})
