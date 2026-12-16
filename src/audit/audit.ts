import { appendFileSync, mkdirSync, readFileSync, readdirSync, renameSync, rmSync, symlinkSync, unlinkSync } from "node:fs"
import { homedir } from "node:os"
import { join } from "node:path"

export type Effect = "allow" | "deny"

/** One thing the sandbox allowed or refused: a file tool reaching a protected path, a network tool call, or a connection through the proxy. */
export interface AuditEntry {
  time: number
  sessionID: string
  directory: string
  action: string
  resources: readonly string[]
  effect: Effect
  by: "sandbox"
  /** Why it was refused. */
  why?: string
}

export type SandboxEntry = Omit<AuditEntry, "directory" | "by">

export const DEFAULT_DATA_DIR = join(homedir(), ".local", "state", "opencode-sandbox")

const KEEP_MONTHS = 6
const MAX_RESOURCE_CHARS = 500
const MAX_WHY_CHARS = 500
const FILE = /^audit-(\d{4})-(0[1-9]|1[0-2])\.jsonl$/

export const monthLabel = (time: number) => {
  const date = new Date(time)
  return `${date.getUTCFullYear()}-${String(date.getUTCMonth() + 1).padStart(2, "0")}`
}

export const monthFile = (time: number) => `audit-${monthLabel(time)}.jsonl`

const monthStart = (year: number, month: number) => Date.UTC(year, month - 1, 1)

function tildify(text: string): string {
  const home = homedir()
  if (!home || home === "/") return text
  let out = ""
  let from = 0
  for (let at = text.indexOf(home); at !== -1; at = text.indexOf(home, from)) {
    const next = text[at + home.length]
    const before = text[at - 1]
    out += text.slice(from, at)
    out += (next === undefined || next === "/") && (before === undefined || !/[\w.~-]/.test(before)) ? "~" : home
    from = at + home.length
  }
  return out + text.slice(from)
}

/** Drops the query string, fragment and password. A bare `?` stays where a query was and a placeholder user where credentials were, so a reader of the log can tell a request carried them. */
function stripUrlDetail(text: string): string {
  try {
    const url = new URL(text)
    if (url.search !== "") url.search = "?"
    url.hash = ""
    if (url.username !== "" || url.password !== "") {
      url.username = "redacted"
      url.password = ""
    }
    return url.toString()
  } catch {
    return text.replace(/#.*$/s, "").replace(/\?.*$/s, "?")
  }
}

const truncate = (text: string, max: number) => (text.length > max ? text.slice(0, max) + "…" : text)

/** Shortens what the log keeps: home becomes `~`, URLs lose query strings, long text is cut. */
export function sanitize(entry: AuditEntry): AuditEntry {
  const resources = entry.resources.map((r) => truncate(tildify(entry.action === "webfetch" ? stripUrlDetail(r) : r), MAX_RESOURCE_CHARS))
  return { ...entry, directory: tildify(entry.directory), resources, ...(entry.why ? { why: truncate(tildify(entry.why), MAX_WHY_CHARS) } : {}) }
}

export const LATEST_LINK = "audit.jsonl"

function repoint(dir: string, name: string): boolean {
  const tmp = join(dir, `.${LATEST_LINK}.${process.pid}`)
  try {
    rmSync(tmp, { force: true })
    symlinkSync(name, tmp)
    renameSync(tmp, join(dir, LATEST_LINK))
    return true
  } catch {
    rmSync(tmp, { force: true })
    return false
  }
}

export function createWriter(dir: string): (entry: AuditEntry) => void {
  mkdirSync(dir, { recursive: true, mode: 0o700 })
  let linked = ""
  return (entry) => {
    const name = monthFile(entry.time)
    try {
      appendFileSync(join(dir, name), JSON.stringify(sanitize(entry)) + "\n", { mode: 0o600 })
    } catch {
      return
    }
    if (name > linked && repoint(dir, name)) linked = name
  }
}

/** Deletes monthly files whose month ended more than 6 months ago. */
export function prune(dir: string, now: number = Date.now()): string[] {
  const removed: string[] = []
  let names: string[]
  try {
    names = readdirSync(dir).sort()
  } catch {
    return removed
  }
  for (const name of names) {
    const match = FILE.exec(name)
    if (!match) continue
    if (monthStart(Number(match[1]), Number(match[2]) + 1 + KEEP_MONTHS) > now) continue
    try {
      unlinkSync(join(dir, name))
      removed.push(name)
    } catch {}
  }
  return removed
}

export interface ReadOptions {
  since?: number
  until?: number
}

export function readEntries(dir: string, { since = 0, until = Infinity }: ReadOptions = {}): AuditEntry[] {
  let names: string[]
  try {
    names = readdirSync(dir).sort()
  } catch {
    return []
  }
  const entries: AuditEntry[] = []
  for (const name of names) {
    const match = FILE.exec(name)
    if (!match) continue
    const start = monthStart(Number(match[1]), Number(match[2]))
    if (monthStart(Number(match[1]), Number(match[2]) + 1) <= since || start > until) continue
    let text: string
    try {
      text = readFileSync(join(dir, name), "utf8")
    } catch {
      continue
    }
    for (const line of text.split("\n")) {
      if (!line) continue
      try {
        const entry = JSON.parse(line) as AuditEntry
        // Logs from versions that also recorded the permission judge hold entries that are not the sandbox's.
        if (entry.by === "sandbox" && typeof entry.time === "number" && entry.time >= since && entry.time <= until) entries.push(entry)
      } catch {}
    }
  }
  return entries.sort((a, b) => a.time - b.time)
}
