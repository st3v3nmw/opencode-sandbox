import { describe, expect, test } from "bun:test"
import { mkdtempSync, readFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { writeSnapshot } from "../src/snapshot.ts"

const index = join(import.meta.dir, "..", "cli", "index.ts")

const scratch = () => mkdtempSync(join(tmpdir(), "sandbox-cli-"))

function run(args: string[], cwd = scratch()) {
  const home = scratch()
  const result = Bun.spawnSync(["bun", index, ...args], { cwd, env: { PATH: process.env.PATH, HOME: home, XDG_CONFIG_HOME: join(home, "config") }, stdout: "pipe", stderr: "pipe" })
  return { code: result.exitCode, out: result.stdout.toString(), err: result.stderr.toString() }
}

describe("the command line", () => {
  test("names its commands, prints version, and refuses unknown commands", () => {
    expect(run(["--help"]).out).toContain("policy")
    const { version } = JSON.parse(readFileSync(join(import.meta.dir, "..", "package.json"), "utf8")) as { version: string }
    expect(run(["--version"])).toEqual({ code: 0, out: `${version}\n`, err: "" })
    expect(run(["-v"])).toEqual({ code: 0, out: `${version}\n`, err: "" })
    const unknown = run(["nope"])
    expect(unknown.code).toBe(1)
    expect(unknown.err).toContain('unknown command "nope"')
  })

  test("policy refuses an option it does not have, and one with no value, with a message and a failing exit", () => {
    const unknown = run(["policy", "--bogus"])
    expect([unknown.code, unknown.err]).toEqual([1, "unknown option --bogus\n"])
    const missing = run(["policy", "--data-dir"])
    expect([missing.code, missing.err]).toEqual([1, "--data-dir needs a value\n"])
  })

  test("policy says when no sandbox has started, and distinguishes an unmatched --project", () => {
    const dir = scratch()
    const empty = run(["policy", "--data-dir", dir])
    expect(empty.code).toBe(0)
    expect(empty.out).toContain("no policy found")
    writeSnapshot(dir, { project: "/work/api", time: Date.now(), active: true, entries: [] })
    const missed = run(["policy", "--data-dir", dir, "--project", "web"])
    expect(missed.code).toBe(0)
    expect(missed.out).toContain('no policy matches project "web"')
  })
})
