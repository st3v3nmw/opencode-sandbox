import { DEFAULT_DATA_DIR } from "./audit/audit.ts"
import { LEVELS, type Files } from "./sandbox/policy.ts"
import { ENTRY } from "./sandbox/env.ts"
import { NETWORKS, parseAllowRule, type Network } from "./sandbox/network.ts"
import { dirs, expandPath, unknownVariables } from "./sandbox/paths.ts"

export interface Settings {
  enabled: boolean
  dataDir: string
  auditLog: { enabled: boolean }
  filesystem: Files
  /** Names or patterns of variables commands do not inherit, and `!NAME` for ones kept despite the defaults. */
  env: string[]
  network: Network
  projects: Record<string, { filesystem: Files; env: string[]; network?: Network }>
}

type Raw = Readonly<Record<string, unknown>>

const isRecord = (value: unknown): value is Raw =>
  typeof value === "object" && value !== null && !Array.isArray(value)

function flag(value: unknown, name: string): boolean {
  if (value !== undefined && typeof value !== "boolean") throw new Error(`${name} must be true or false`)
  return value ?? false
}

/** Refuses keys the plugin does not know, because in a policy a misspelled one that is ignored protects nothing. */
function only(value: Raw, name: string, known: readonly string[], hints: Readonly<Record<string, string>> = {}) {
  const unknown = Object.keys(value).find((key) => !known.includes(key))
  if (unknown !== undefined) throw new Error(`${name}.${unknown} is not an option${hints[unknown] ? ` (${hints[unknown]})` : ""}. The options are ${known.join(", ")}`)
}

const RENAMED = { files: "files is now filesystem, a map from a path to deny, read-only or read-write" }

const REMOVED = {
  sandbox: "its options now sit directly under options, as in { \"enabled\": true, \"network\": \"deny\" }",
  judge: "the permission judge was removed, so OpenCode's own permission rules decide what runs and the sandbox limits what it can reach",
  stopAfter: "the permission judge was removed",
  escalateAfter: "the permission judge was removed",
  apiStyle: "the permission judge was removed",
  context: "the permission judge was removed",
  auditDir: "use dataDir, and auditLog.enabled to turn the log off",
}

function filesystem(value: unknown, name: string): Files {
  if (value === undefined) return {}
  if (!isRecord(value)) throw new Error(`${name} must be an object from a path to ${LEVELS.join(", ")}`)
  for (const [path, level] of Object.entries(value)) {
    if (!path.trim()) throw new Error(`${name} has an empty path`)
    const unknown = unknownVariables(path)
    if (unknown.length) throw new Error(`${name}: unknown variable \${${unknown[0]}} in "${path}"`)
    if (path.split("/").some((segment) => segment.includes("**") && segment !== "**")) throw new Error(`${name}: "${path}" uses ** inside a name, and ** must be a whole segment, as in "${"${project}"}/**/.env"`)
    if (!LEVELS.includes(level as never)) throw new Error(`${name}["${path}"] must be one of ${LEVELS.join(", ")}`)
  }
  return value as Files
}

function network(value: unknown, name = "network"): Network {
  if (value === undefined) return "allow"
  if (typeof value === "string") {
    if (!NETWORKS.includes(value as (typeof NETWORKS)[number])) {
      throw new Error(`${name} must be one of ${NETWORKS.join(", ")}, or an object such as { "allow": ["proxy.golang.org"] }`)
    }
    return value as Network
  }
  if (!isRecord(value)) {
    throw new Error(`${name} must be one of ${NETWORKS.join(", ")}, or an object such as { "allow": ["proxy.golang.org"] }`)
  }
  only(value, name, ["allow"], {
    webfetch: "webfetch and websearch are governed by OpenCode permissions, and the plugin always refuses private and loopback addresses for webfetch",
    websearch: "webfetch and websearch are governed by OpenCode permissions",
  })
  if (!Array.isArray(value.allow)) {
    throw new Error(`${name}.allow must be a list of hostnames such as ["proxy.golang.org", "*.github.com"]`)
  }
  const allow: string[] = []
  for (const entry of value.allow) {
    if (typeof entry !== "string") throw new Error(`${name}.allow entries must be strings`)
    const rule = parseAllowRule(entry)
    allow.push(rule.raw)
  }
  return { allow }
}

function envEntries(value: unknown, name = "env"): string[] {
  if (value === undefined) return []
  if (!Array.isArray(value)) throw new Error(`${name} must be a list of names, such as ["AWS_*", "!SSH_AUTH_SOCK"]`)
  for (const entry of value) {
    if (typeof entry !== "string" || !ENTRY.test(entry)) throw new Error(`${name} has "${String(entry)}", which must be a name or a pattern with *, with ! in front to keep it`)
  }
  return value as string[]
}

function parseProjects(raw: unknown): Settings["projects"] {
  if (raw === undefined) return {}
  if (!isRecord(raw)) throw new Error("projects must be an object from a directory to its overrides")
  const projects: Settings["projects"] = {}
  for (const [directory, entry] of Object.entries(raw)) {
    const name = `projects["${directory}"]`
    if (!isRecord(entry)) throw new Error(`${name} must be an object such as { "filesystem": {} }`)
    only(entry, name, ["filesystem", "env", "network"], { ...RENAMED, sandbox: "its options now sit directly under the directory" })
    const unknown = unknownVariables(directory)
    if (unknown.length) throw new Error(`${name}: unknown variable \${${unknown[0]}}`)
    if (/[*?]/.test(directory)) throw new Error(`${name} names a directory, so it cannot hold * or ?`)
    if (directory.includes("${project}")) throw new Error(`${name} cannot use \${project}, which is what picks the project`)
    const net = entry.network !== undefined ? network(entry.network, `${name}.network`) : undefined
    projects[directory] = {
      filesystem: filesystem(entry.filesystem, `${name}.filesystem`),
      env: envEntries(entry.env, `${name}.env`),
      ...(net !== undefined ? { network: net } : {}),
    }
  }
  return projects
}

/** `directory` is where a relative `dataDir` is taken from: the project OpenCode was started in. */
export function parseOptions(raw: Raw, directory = process.cwd()): Settings {
  only(raw, "options", ["enabled", "network", "filesystem", "env", "projects", "dataDir", "auditLog"], { ...REMOVED, ...RENAMED })

  if (raw.auditLog !== undefined && !isRecord(raw.auditLog)) {
    throw new Error('auditLog must be an object such as { "enabled": false }')
  }
  if (raw.auditLog !== undefined) only(raw.auditLog, "auditLog", ["enabled"])
  const { enabled: logged } = raw.auditLog ?? {}
  if (logged !== undefined && typeof logged !== "boolean") throw new Error("auditLog.enabled must be true or false")

  const chosen = raw.dataDir ?? DEFAULT_DATA_DIR
  if (typeof chosen !== "string" || !chosen.trim()) throw new Error("dataDir must be a directory path")
  if (chosen.includes("${project}")) throw new Error("dataDir cannot use ${project}, because it does not depend on the project")
  if (chosen.includes("${plugin}")) throw new Error("dataDir cannot use ${plugin}, because it is what names that directory")
  const dataDir = expandPath(chosen, dirs(directory))

  return {
    enabled: flag(raw.enabled, "enabled"),
    dataDir,
    auditLog: { enabled: logged ?? true },
    filesystem: filesystem(raw.filesystem, "filesystem"),
    env: envEntries(raw.env),
    network: network(raw.network),
    projects: parseProjects(raw.projects),
  }
}
