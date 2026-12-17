import { describe, expect, test } from "bun:test"
import { scrub } from "../src/env.ts"

describe("scrub", () => {
  test("drops nothing unless env names it, however a variable is named or valued", () => {
    expect(scrub({ GITHUB_TOKEN: "x", SSH_AUTH_SOCK: "/s", A: "ghp_" + "a".repeat(36), PATH: "/bin" })).toEqual([])
  })

  test("drops a name, and every name a pattern with * covers, and sorts them", () => {
    const env = { FOO_ID: "1", AWS_REGION: "x", SSH_AUTH_SOCK: "/s", GITHUB_TOKEN: "t", NPM_TOKEN: "u", PATH: "/bin" }
    expect(scrub(env, ["FOO_*", "AWS_REGION", "*_TOKEN"])).toEqual(["AWS_REGION", "FOO_ID", "GITHUB_TOKEN", "NPM_TOKEN"])
    expect(scrub(env, ["SSH_AUTH_SOCK"])).toEqual(["SSH_AUTH_SOCK"])
  })

  test("a pattern matches the whole name, and treats everything but * literally", () => {
    expect(scrub({ AWS: "1", AWS_X: "2", XAWS_X: "3", "A.B": "4", AXB: "5" }, ["AWS_*"])).toEqual(["AWS_X"])
    expect(scrub({ AB: "1", A_B: "2" }, ["A_B"])).toEqual(["A_B"])
  })

  test("never returns a value, and skips names a shell cannot hold and variables that are unset", () => {
    expect(JSON.stringify(scrub({ TOKEN_A: "hunter2-secret" }, ["TOKEN_*"]))).not.toContain("hunter2")
    expect(scrub({ "BAD-NAME-KEY": "x", UNSET_KEY: undefined }, ["*"])).toEqual([])
  })
})
