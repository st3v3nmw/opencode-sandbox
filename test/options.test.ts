import { describe, expect, test } from "bun:test"
import { DEFAULT_DATA_DIR, parseOptions } from "../src/options.ts"

const bad = (options: Record<string, unknown>, message: string) => expect(() => parseOptions(options)).toThrow(message)

const warned = (options: Record<string, unknown>) => {
  const warnings: string[] = []
  parseOptions(options, undefined, (message) => warnings.push(message))
  return warnings
}

describe("parseOptions defaults", () => {
  test("nothing is required", () => {
    expect(parseOptions({})).toEqual({
      dataDir: DEFAULT_DATA_DIR,
      filesystem: {},
      env: [],
      network: "allow",
      projects: {},
    })
  })
})

describe("parseOptions overrides", () => {
  test("every option can be set", () => {
    expect(parseOptions({ dataDir: "/tmp/data", network: "deny", env: ["AWS_*"], filesystem: { "~/.aws": "deny" } })).toMatchObject({
      dataDir: "/tmp/data",
      network: "deny",
      env: ["AWS_*"],
      filesystem: { "~/.aws": "deny" },
    })
  })

  test("env takes names and patterns, and refuses anything else", () => {
    expect(parseOptions({ env: ["AWS_*", "SSH_AUTH_SOCK"] }).env).toEqual(["AWS_*", "SSH_AUTH_SOCK"])
    for (const env of ["AWS_*", ["A=B"], [""], ["!NAME"], [1]]) bad({ env }, "env")
  })

  test("network is allow or deny, a host allowlist, and allow when not set", () => {
    expect(parseOptions({}).network).toBe("allow")
    for (const network of ["allow", "deny"] as const) expect(parseOptions({ network }).network).toBe(network)
    expect(parseOptions({ network: { allow: ["@loopback", "@private:443", "@link-local"] } }).network).toEqual({ allow: ["@loopback", "@private:443", "@link-local"] })
    bad({ network: "loopback" }, '"loopback" was replaced by { "allow": ["@loopback"] }')
    bad({ network: { allow: ["@lan"] } }, 'unknown group "@lan"')
    bad({ network: { allow: ["@private:0"] } }, "invalid port")
    expect(parseOptions({ network: { allow: ["proxy.golang.org", "*.github.com:22"] } }).network).toEqual({ allow: ["proxy.golang.org", "*.github.com:22"] })
    for (const network of ["local", "off", true, ""]) bad({ network }, "network must be one of allow, deny")
    bad({ network: {} }, "network.allow must be a list of hostnames")
    bad({ network: { allow: [1] } }, "network.allow entries must be strings")
    bad({ network: { allow: ["10.0.0.1"] } }, "IP literals are not allowed")
  })

  test("the webfetch and websearch flags of earlier versions are warned about, saying what governs those tools now", () => {
    expect(warned({ network: { allow: [], webfetch: true } })).toEqual([expect.stringContaining("network.webfetch is not an option and is ignored (webfetch follows the allowlist")])
    expect(warned({ network: { allow: [], websearch: true } })).toEqual([expect.stringContaining("network.websearch is not an option and is ignored (websearch runs only while the network is open")])
  })

  test("filesystem gives a level for each path", () => {
    const filesystem = { "~/.aws": "deny", "${project}/.git/hooks": "read-only", "~/.aws/config": "read-write" } as const
    expect(parseOptions({ filesystem }).filesystem).toEqual(filesystem)
  })

  test("projects override the sandbox of the directories they name", () => {
    const projects = { "~/work/api": { filesystem: { "${project}/.env": "read-write" } }, "/srv": {} } as const
    expect(parseOptions({ projects }).projects).toEqual({ "~/work/api": { filesystem: { "${project}/.env": "read-write" }, env: [] }, "/srv": { filesystem: {}, env: [] } })
  })

  test("a project can also drop environment variables and choose its own network", () => {
    const projects = { "/srv": { env: ["PROJECT_TOKEN", "AWS_*"], network: "deny" } }
    expect(parseOptions({ projects }).projects).toEqual({ "/srv": { filesystem: {}, env: ["PROJECT_TOKEN", "AWS_*"], network: "deny" } })
    bad({ projects: { "/srv": { env: "X" } } }, 'projects["/srv"].env must be a list')
    bad({ projects: { "/srv": { env: ["a b"] } } }, 'projects["/srv"].env has "a b"')
  })

  test("an option of the wrong shape is refused, naming it", () => {
    bad({ filesystem: [] }, "filesystem must be an object from a path to deny, read-only, read-write")
    bad({ filesystem: { "~/.aws": "none" } }, 'filesystem["~/.aws"] must be one of deny, read-only, read-write')
    bad({ filesystem: { " ": "deny" } }, "filesystem has an empty path")
  })

  test("a key the plugin does not have is warned about, naming the options, and the rest of the config still applies", () => {
    expect(warned({ enable: true })).toEqual([expect.stringContaining("options.enable is not an option and is ignored. The options are network, filesystem")])
    expect(warned({ files: { "~/.aws": "deny" } })).toEqual([expect.stringContaining("options.files is not an option and is ignored (files is now filesystem")])
    expect(warned({ auditLog: { enabled: false } })).toEqual([expect.stringContaining("options.auditLog is not an option and is ignored")])
    expect(warned({ enabled: true })).toEqual([expect.stringContaining("options.enabled is not an option and is ignored")])
    expect(parseOptions({ enabled: true, network: "deny" }, undefined, () => {}).network).toBe("deny")
  })

  test("the sandbox and judge options of earlier versions are warned about, saying what replaced them", () => {
    expect(warned({ sandbox: {} })).toEqual([expect.stringContaining("options.sandbox is not an option and is ignored (its options now sit directly under options")])
    expect(warned({ judge: { provider: "openrouter", model: "a/b" } })).toEqual([expect.stringContaining("options.judge is not an option and is ignored (the permission judge was removed")])
    expect(warned({ escalateAfter: 5 })).toEqual([expect.stringContaining("options.escalateAfter is not an option and is ignored")])
    expect(warned({ projects: { "/a": { sandbox: { env: [] } } } })).toEqual([expect.stringContaining('projects["/a"].sandbox is not an option and is ignored (its options now sit directly under the directory')])
  })

  test("a variable that does not exist is refused, naming it", () => {
    bad({ filesystem: { "${nope}/x": "deny" } }, 'unknown variable ${nope} in "${nope}/x"')
    bad({ projects: { "${nope}": {} } }, "unknown variable ${nope}")
    bad({ dataDir: "${nope}/x" }, "unknown variable ${nope}")
  })

  test("${project} is for paths in the sandbox, and not for what picks the project or where the plugin keeps its files", () => {
    bad({ projects: { "${project}": {} } }, "cannot use ${project}")
    bad({ dataDir: "${project}/.data" }, "dataDir cannot use ${project}")
    bad({ dataDir: "${plugin}/x" }, "dataDir cannot use ${plugin}")
  })

  test("a pattern may use * and ?, and ** only as a whole segment", () => {
    const path = (name: string) => () => parseOptions({ filesystem: { [name]: "deny" } })
    expect(path("${project}/**/.env")).not.toThrow()
    expect(path("~/.ssh/id_*")).not.toThrow()
    expect(path("${project}/a**b")).toThrow("** must be a whole segment")
    expect(path("${project}/**x/.env")).toThrow("** must be a whole segment")
  })

  test("a project is named by a directory, which has no wildcard", () => {
    bad({ projects: { "~/work/*": {} } }, "names a directory, so it cannot hold * or ?")
  })

  test("projects of the wrong shape are refused, and an unknown key in one is warned about with the keys it may have", () => {
    bad({ projects: [] }, "projects must be an object")
    bad({ projects: { "/a": true } }, 'projects["/a"] must be an object')
    expect(warned({ projects: { "/a": { file: {} } } })).toEqual([expect.stringContaining('projects["/a"].file is not an option and is ignored. The options are filesystem, env, network')])
    bad({ projects: { "/a": { filesystem: { "/x": "all" } } } }, 'projects["/a"].filesystem["/x"] must be one of')
  })

  test("a relative dataDir is taken from the directory OpenCode is in, not from where the process happens to be", () => {
    expect(parseOptions({ dataDir: "logs" }, "/work/app").dataDir).toBe("/work/app/logs")
    expect(parseOptions({ dataDir: "/abs/logs" }, "/work/app").dataDir).toBe("/abs/logs")
  })

  test("dataDir takes variables and ~", () => {
    expect(parseOptions({ dataDir: "~/logs" }).dataDir).toBe(`${process.env.HOME}/logs`)
    expect(parseOptions({ dataDir: "${state}/mine" }).dataDir).toMatch(/\/mine$/)
  })
})

describe("parseOptions rejections", () => {
  test.each([[true], [""], [5], ["   "]])("dataDir rejects %p", (value) => {
    bad({ dataDir: value }, "dataDir must be a directory path")
  })
})
