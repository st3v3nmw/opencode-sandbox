import { describe, expect, test } from "bun:test"
import type { AuditEntry } from "../../src/audit/audit.ts"
import { formatActions, formatMonthly, monthly, parseWhen, summarize, top } from "../../src/audit/stats.ts"

const at = (iso: string) => Date.parse(iso)

const entry = (over: Partial<AuditEntry> = {}): AuditEntry => ({
  time: at("2026-11-17T07:00:00Z"),
  sessionID: "s",
  directory: "/work/app",
  action: "read",
  resources: ["/x"],
  effect: "deny",
  by: "sandbox",
  ...over,
})

describe("summarize", () => {
  test("counts what was allowed and refused, per action, busiest first", () => {
    const stats = summarize([
      entry({ action: "network", effect: "allow" }),
      entry({ action: "network", effect: "allow" }),
      entry({ action: "network", effect: "deny" }),
      entry({ action: "read" }),
      entry({ action: "edit" }),
      entry({ action: "edit" }),
    ])
    expect(stats).toMatchObject({ seen: 6, allowed: 2, denied: 4 })
    expect(stats.byAction).toEqual([
      { action: "network", seen: 3, allowed: 2, denied: 1 },
      { action: "edit", seen: 2, allowed: 0, denied: 2 },
      { action: "read", seen: 1, allowed: 0, denied: 1 },
    ])
  })

  test("an empty log summarizes to nothing", () => {
    expect(summarize([])).toEqual({ seen: 0, allowed: 0, denied: 0, byAction: [] })
  })
})

describe("monthly", () => {
  test("groups by UTC month, oldest first", () => {
    const rows = monthly([entry({ time: at("2026-12-02T00:00:00Z") }), entry({ time: at("2026-11-30T23:59:59Z") }), entry({ time: at("2026-11-01T00:00:00Z"), effect: "allow" })])
    expect(rows.map((r) => [r.month, r.stats.seen, r.stats.denied])).toEqual([
      ["2026-11", 2, 1],
      ["2026-12", 1, 1],
    ])
  })
})

describe("top", () => {
  test("ranks refusals by what they reached, and ignores what was allowed", () => {
    const ranked = top([
      entry({ resources: ["/a"] }),
      entry({ resources: ["/a"] }),
      entry({ resources: ["/b"] }),
      entry({ action: "network", effect: "allow", resources: ["proxy.golang.org:443"] }),
    ])
    expect(ranked).toEqual([
      { label: "read /a", count: 2 },
      { label: "read /b", count: 1 },
    ])
  })

  test("stops at the limit", () => {
    expect(top([entry({ resources: ["/a"] }), entry({ resources: ["/b"] }), entry({ resources: ["/c"] })], 2)).toHaveLength(2)
  })
})

describe("parseWhen", () => {
  const now = at("2026-11-17T07:00:00Z")

  test("reads a span before now, or a date", () => {
    expect(parseWhen("30d", now)).toBe(now - 30 * 86_400_000)
    expect(parseWhen("12h", now)).toBe(now - 12 * 3_600_000)
    expect(parseWhen("2026-11-01", now)).toBe(at("2026-11-01T00:00:00Z"))
  })

  test("a date that ends a window includes its whole day", () => {
    expect(parseWhen("2026-11-01", now, { inclusive: true })).toBe(at("2026-11-01T23:59:59.999Z"))
  })

  test("refuses what it cannot read", () => {
    expect(() => parseWhen("soon", now)).toThrow('cannot read "soon"')
  })
})

describe("formatActions", () => {
  test("lists each action with its shares, and a total when there is more than one", () => {
    const text = formatActions(summarize([entry({ action: "network", effect: "allow" }), entry({ action: "network" }), entry({ action: "read" })]).byAction)
    const lines = text.split("\n")
    expect(lines[0]).toMatch(/ACTION\s+REQUESTS\s+ALLOWED\s+DENIED/)
    expect(lines[1]).toMatch(/^network\s+2\s+50\.0%\s+50\.0%$/)
    expect(lines[3]).toMatch(/^TOTAL\s+3\s+33\.3% \(1\)\s+66\.7% \(2\)$/)
  })

  test("folds the quietest actions beyond the limit into others", () => {
    const rows = summarize(["a", "b", "c", "d"].map((action) => entry({ action }))).byAction
    expect(formatActions(rows, 2)).toContain("others (2)")
    expect(formatActions(rows, 0)).not.toContain("others")
  })
})

describe("formatMonthly", () => {
  test("one row per month and a total", () => {
    const entries = [entry({ time: at("2026-10-01T00:00:00Z") }), entry({ time: at("2026-11-01T00:00:00Z"), effect: "allow" })]
    const lines = formatMonthly(monthly(entries), summarize(entries)).split("\n")
    expect(lines[0]).toMatch(/MONTH\s+REQUESTS\s+DENIED/)
    expect(lines[1]).toMatch(/^Oct 2026\s+1\s+100\.0% \(1\)$/)
    expect(lines[3]).toMatch(/^TOTAL\s+2\s+50\.0% \(1\)$/)
  })
})
