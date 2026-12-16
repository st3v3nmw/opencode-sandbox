import { monthLabel, type AuditEntry } from "./audit.ts"
import { parseDuration } from "../duration.ts"

export interface ActionStats {
  action: string
  seen: number
  allowed: number
  denied: number
}

export interface Stats {
  seen: number
  allowed: number
  denied: number
  byAction: ActionStats[]
}

export function summarize(entries: readonly AuditEntry[]): Stats {
  const actions = new Map<string, ActionStats>()
  let allowed = 0
  let denied = 0

  for (const entry of entries) {
    const row = actions.get(entry.action) ?? { action: entry.action, seen: 0, allowed: 0, denied: 0 }
    actions.set(entry.action, row)
    row.seen++
    if (entry.effect === "deny") {
      denied++
      row.denied++
    } else {
      allowed++
      row.allowed++
    }
  }

  return {
    seen: entries.length,
    allowed,
    denied,
    byAction: [...actions.values()].sort((a, b) => b.seen - a.seen || a.action.localeCompare(b.action)),
  }
}

export interface MonthStats {
  month: string
  stats: Stats
}

export function monthly(entries: readonly AuditEntry[]): MonthStats[] {
  const groups = new Map<string, AuditEntry[]>()
  for (const entry of entries) {
    const month = monthLabel(entry.time)
    const group = groups.get(month)
    if (group) group.push(entry)
    else groups.set(month, [entry])
  }
  return [...groups.entries()]
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([month, group]) => ({ month, stats: summarize(group) }))
}

export interface Ranked {
  label: string
  count: number
}

/** The most frequent refusals, by what they reached. */
export function top(entries: readonly AuditEntry[], limit = 10): Ranked[] {
  const counts = new Map<string, number>()
  for (const entry of entries) {
    if (entry.effect !== "deny") continue
    const label = `${entry.action} ${entry.resources.join(" ; ")}`
    counts.set(label, (counts.get(label) ?? 0) + 1)
  }
  return [...counts.entries()]
    .map(([label, count]) => ({ label, count }))
    .sort((a, b) => b.count - a.count || a.label.localeCompare(b.label))
    .slice(0, limit)
}

/** `30d`, `4w` and `12h` mean that long before `now`; anything else must be a date such as `2026-11-01`. With `inclusive`, a date-only string means the end of that UTC day. */
export function parseWhen(text: string, now: number, { inclusive = false }: { inclusive?: boolean } = {}): number {
  const trimmed = text.trim()
  const ago = parseDuration(trimmed)
  if (ago !== undefined) return now - ago
  const time = Date.parse(trimmed)
  if (Number.isNaN(time)) throw new Error(`cannot read "${text}": use 30d, 4w, 12h or a date like 2026-11-01`)
  return inclusive && /^\d{4}-\d{2}-\d{2}$/.test(trimmed) ? time + 86_400_000 - 1 : time
}

const rate = (part: number, whole: number) => (whole ? `${((part / whole) * 100).toFixed(1)}%` : "-")
const share = (part: number, whole: number) => (whole ? `${rate(part, whole)} (${part})` : "-")
const cell = (value: string | number, width: number) => String(value).padStart(width)

const sumActions = (action: string, rows: readonly ActionStats[]): ActionStats =>
  rows.reduce((sum, row) => ({ ...sum, seen: sum.seen + row.seen, allowed: sum.allowed + row.allowed, denied: sum.denied + row.denied }), { action, seen: 0, allowed: 0, denied: 0 })

/** The busiest `limit` actions (0 for all), the rest folded into `others`, then a total. */
export function formatActions(rows: readonly ActionStats[], limit = 8): string {
  const fold = limit > 0 && rows.length > limit + 1
  const shown = fold ? [...rows.slice(0, limit), sumActions(`others (${rows.length - limit})`, rows.slice(limit))] : [...rows]
  if (rows.length > 1) shown.push(sumActions("TOTAL", rows))

  const headers = ["REQUESTS", "ALLOWED", "DENIED"]
  const name = Math.max(6, ...shown.map((a) => a.action.length))
  const measure = rows.length > 1 ? (i: number) => (i === shown.length - 1 ? share : rate) : () => rate
  const body = shown.map((a, i) => {
    const show = measure(i)
    return [String(a.seen), show(a.allowed, a.seen), show(a.denied, a.seen)]
  })
  const widths = headers.map((h, i) => Math.max(h.length, ...body.map((cells) => cells[i]!.length)) + 4)
  const row = (label: string, cells: string[]) => label.padEnd(name + 2) + cells.map((c, i) => c.padStart(widths[i]!)).join("")
  return [row("ACTION", headers), ...shown.map((a, i) => row(a.action, body[i]!))].join("\n")
}

const monthName = (month: string) => {
  const [year, number] = month.split("-").map(Number)
  return new Date(Date.UTC(year!, number! - 1, 1)).toLocaleString("en-US", { month: "short", year: "numeric", timeZone: "UTC" })
}

/** One row per month, plus a `total` row when there is more than one. */
export function formatMonthly(rows: readonly MonthStats[], total?: Stats): string {
  const lines: [string, Stats][] = rows.map(({ month, stats }) => [monthName(month), stats])
  if (total && rows.length > 1) lines.push(["TOTAL", total])

  const label = 9
  const denied = Math.max(7, ...lines.map(([, stats]) => share(stats.denied, stats.seen).length)) + 3
  const header = ["MONTH".padEnd(label), cell("REQUESTS", 8), cell("DENIED", denied)].join(" ")
  const line = (name: string, stats: Stats) => [name.padEnd(label), cell(stats.seen, 8), cell(share(stats.denied, stats.seen), denied)].join(" ")
  return [header, ...lines.map(([name, stats]) => line(name, stats))].join("\n")
}
