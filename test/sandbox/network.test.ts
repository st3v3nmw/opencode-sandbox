import { afterEach, describe, expect, test } from "bun:test"
import { spawn, spawnSync } from "node:child_process"
import { existsSync, mkdtempSync, rmSync } from "node:fs"
import { createServer as createHttpServer, request as httpRequest } from "node:http"
import { connect as netConnect, type AddressInfo } from "node:net"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { parseOptions } from "../../src/options.ts"
import { checkWebfetchUrl, guardNetwork } from "../../src/sandbox/guard.ts"
import {
  compileAllowlist,
  isPrivateIP,
  matchHost,
  parseAllowRule,
  proxySocketPath,
  startNetworkProxy,
  type HostLookup,
  type Network,
  type NetworkDecision,
} from "../../src/sandbox/network.ts"
import { startSandbox } from "../../src/sandbox/setup.ts"
import { bwrapScript, seatbeltProfile } from "../../src/sandbox/wrapper.ts"

const dirs: string[] = []
const tempDir = () => {
  const d = mkdtempSync(join(tmpdir(), "sandbox-net-"))
  dirs.push(d)
  return d
}

afterEach(() => {
  while (dirs.length) rmSync(dirs.pop()!, { recursive: true, force: true })
})

const publicLookup: HostLookup = async () => [{ address: "93.184.216.34", family: 4 }]
const privateLookup: HostLookup = async () => [{ address: "169.254.169.254", family: 4 }]
const mappedPrivateLookup: HostLookup = async () => [{ address: "::ffff:127.0.0.1", family: 6 }]

describe("parseAllowRule and matchHost", () => {
  test("parses exact hosts, wildcards, trailing dots, and optional ports", () => {
    const rules = compileAllowlist(["Proxy.Golang.Org.", "*.github.com", "registry.internal.example:8443"])
    expect(matchHost("proxy.golang.org", 443, rules)).toBe(true)
    expect(matchHost("proxy.golang.org", 80, rules)).toBe(true)
    expect(matchHost("proxy.golang.org", 22, rules)).toBe(false)
    expect(matchHost("api.github.com", 443, rules)).toBe(true)
    expect(matchHost("sub.api.github.com", 443, rules)).toBe(true)
    expect(matchHost("github.com", 443, rules)).toBe(false)
    expect(matchHost("evil-github.com", 443, rules)).toBe(false)
    expect(matchHost("registry.internal.example", 8443, rules)).toBe(true)
    expect(matchHost("registry.internal.example", 443, rules)).toBe(false)
    expect(matchHost("127.0.0.1", 443, rules)).toBe(false)
  })

  test("rejects malformed or overly broad allowlist entries", () => {
    for (const bad of ["", " ", "*", "**", "*.com", "a.*.example.com", "https://example.com", "example.com/path", "127.0.0.1", "::1", "example.com:0", "example.com:70000", "example.com:abc", "user@example.com"]) {
      expect(() => parseAllowRule(bad)).toThrow()
    }
  })
})

describe("isPrivateIP", () => {
  test("blocks private, loopback, link-local, metadata, CGNAT, multicast, and mapped IPv6 addresses", () => {
    for (const ip of [
      "0.0.0.0",
      "10.0.0.1",
      "100.64.0.1",
      "127.0.0.1",
      "169.254.169.254",
      "172.16.0.1",
      "172.31.255.255",
      "192.168.1.1",
      "224.0.0.1",
      "255.255.255.255",
      "::",
      "::1",
      "fc00::1",
      "fd12:3456::1",
      "fe80::1",
      "ff02::1",
      "::ffff:127.0.0.1",
      "::ffff:169.254.169.254",
      "64:ff9b::10.0.0.1",
    ]) {
      expect(isPrivateIP(ip)).toBe(true)
    }
  })

  test("allows global public IPv4 and IPv6 addresses", () => {
    for (const ip of ["1.1.1.1", "8.8.8.8", "93.184.216.34", "172.32.0.1", "100.128.0.1", "2606:2800:220:1:248:1893:25c8:1946", "::ffff:93.184.216.34"]) {
      expect(isPrivateIP(ip)).toBe(false)
    }
  })
})

describe("startNetworkProxy", () => {
  test("blocks disallowed hosts, disallowed ports, and private DNS resolutions on HTTP and CONNECT", async () => {
    const decisions: NetworkDecision[] = []
    const proxy = await startNetworkProxy({
      rules: compileAllowlist(["allowed.example.com", "rebind.example.com", "v6rebind.example.com"]),
      listen: { kind: "tcp", host: "127.0.0.1", port: 0 },
      onDecision: (d) => decisions.push(d),
      lookup: async (host) => {
        if (host === "rebind.example.com") return privateLookup(host)
        if (host === "v6rebind.example.com") return mappedPrivateLookup(host)
        return publicLookup(host)
      },
    })

    try {
      expect(proxy.endpoint.kind).toBe("tcp")
      const port = proxy.endpoint.kind === "tcp" ? proxy.endpoint.port : 0

      const httpViaProxy = (url: string) =>
        new Promise<{ status: number; body: string }>((resolve, reject) => {
          const req = httpRequest({ host: "127.0.0.1", port, method: "GET", path: url }, (res) => {
            let body = ""
            res.setEncoding("utf8")
            res.on("data", (chunk) => (body += chunk))
            res.on("end", () => resolve({ status: res.statusCode ?? 0, body }))
          })
          req.on("error", reject)
          req.end()
        })

      const connectViaProxy = (authority: string) =>
        new Promise<string>((resolve, reject) => {
          const sock = netConnect(port, "127.0.0.1", () => {
            sock.write(`CONNECT ${authority} HTTP/1.1\r\nHost: ${authority}\r\n\r\n`)
          })
          let data = ""
          sock.setEncoding("utf8")
          sock.on("data", (chunk) => (data += chunk))
          sock.on("end", () => resolve(data))
          sock.on("error", reject)
        })

      const blockedHttp = await httpViaProxy("http://evil.example.com/secret")
      expect(blockedHttp.status).toBe(403)
      expect(blockedHttp.body).toContain("Blocked by sandbox network policy")

      const rebindHttp = await httpViaProxy("http://rebind.example.com/")
      expect(rebindHttp.status).toBe(403)
      expect(rebindHttp.body).toContain("private address")

      const v6RebindHttp = await httpViaProxy("http://v6rebind.example.com/")
      expect(v6RebindHttp.status).toBe(403)
      expect(v6RebindHttp.body).toContain("private address")

      const blockedConnect = await connectViaProxy("evil.example.com:443")
      expect(blockedConnect).toStartWith("HTTP/1.1 403 Forbidden")

      const blockedPort = await connectViaProxy("allowed.example.com:22")
      expect(blockedPort).toStartWith("HTTP/1.1 403 Forbidden")

      const rebindConnect = await connectViaProxy("rebind.example.com:443")
      expect(rebindConnect).toStartWith("HTTP/1.1 403 Forbidden")

      expect(decisions.length).toBe(6)
      expect(decisions.every((d) => d.effect === "deny")).toBe(true)

      // SOCKS5 on the same port: blocks disallowed host, disallowed port, IP literals, and private DNS.
      const socks5Connect = (atyp: number, addrBytes: Buffer, targetPort: number) =>
        new Promise<number>((resolve, reject) => {
          const sock = netConnect(port, "127.0.0.1", () => {
            sock.write(Buffer.from([0x05, 0x01, 0x00]))
          })
          let stage = 0
          let buf = Buffer.alloc(0)
          sock.on("data", (chunk: Buffer) => {
            buf = Buffer.concat([buf, chunk])
            if (stage === 0 && buf.length >= 2) {
              expect(buf[0]).toBe(0x05)
              expect(buf[1]).toBe(0x00)
              buf = buf.subarray(2)
              stage = 1
              const portBuf = Buffer.alloc(2)
              portBuf.writeUInt16BE(targetPort, 0)
              const header = atyp === 0x03 ? Buffer.from([0x05, 0x01, 0x00, 0x03, addrBytes.length]) : Buffer.from([0x05, 0x01, 0x00, atyp])
              sock.write(Buffer.concat([header, addrBytes, portBuf]))
            }
            if (stage === 1 && buf.length >= 2) {
              const rep = buf[1]!
              sock.destroy()
              resolve(rep)
            }
          })
          sock.on("error", reject)
        })

      expect(await socks5Connect(0x03, Buffer.from("evil.example.com"), 443)).toBe(0x02)
      expect(await socks5Connect(0x03, Buffer.from("allowed.example.com"), 22)).toBe(0x02)
      expect(await socks5Connect(0x03, Buffer.from("rebind.example.com"), 443)).toBe(0x02)
      expect(await socks5Connect(0x01, Buffer.from([127, 0, 0, 1]), 80)).toBe(0x02)
    } finally {
      await proxy.close()
    }
  })
})

describe("webfetch and execute guards", () => {
  const noRedirect = async () => ({ status: 200, headers: new Headers() })
  const check = (url: string, options: Parameters<typeof checkWebfetchUrl>[1] = {}) => checkWebfetchUrl(url, { lookup: publicLookup, probeFetch: noRedirect, ...options })

  test("checkWebfetchUrl lets public URLs through whatever hosts the network allows, since OpenCode's permission rules choose the sites", async () => {
    expect(await check("https://example.com/guide")).toBeUndefined()
    expect(await check("https://docs.example.com:8443/x")).toBeUndefined()
  })

  test("checkWebfetchUrl refuses other schemes, and private, loopback, link-local and metadata addresses, as literals or by DNS", async () => {
    expect(await check("file:///etc/passwd")).toContain("scheme")
    expect(await check("not a url")).toContain("not a valid URL")
    expect(await check("http://127.0.0.1:8080/admin")).toContain("private address")
    expect(await check("http://[::1]/admin")).toContain("private address")
    expect(await check("http://169.254.169.254/latest/meta-data")).toContain("private address")
    expect(await check("http://10.0.0.5/")).toContain("private address")
    expect(await check("https://rebind.example.org/", { lookup: privateLookup })).toContain("private address")
    expect(await check("https://v6.example.org/", { lookup: mappedPrivateLookup })).toContain("private address")
  })

  test("checkWebfetchUrl follows redirects, and refuses one that leads somewhere private", async () => {
    const via = (location: string) => async (url: string) => (url.includes("start.example.org") ? { status: 302, headers: new Headers({ location }) } : { status: 200, headers: new Headers() })
    expect(await check("https://start.example.org/bounce", { probeFetch: via("http://127.0.0.1:8080/admin") })).toContain("private address")
    expect(await check("https://start.example.org/bounce", { probeFetch: via("https://other.example.org/final") })).toBeUndefined()

    const endless = async () => ({ status: 302, headers: new Headers({ location: "https://start.example.org/again" }) })
    expect(await check("https://start.example.org/loop", { probeFetch: endless })).toBeUndefined()
  })

  const makeEditor = () => {
    const tools = new Map<string, { execute: (input: any, ctx: any) => Promise<string> }>([
      ["webfetch", { execute: async () => "fetched" }],
      ["websearch", { execute: async () => "searched" }],
      ["execute", { execute: async () => "executed" }],
    ])
    return {
      tools,
      editor: {
        get: (id: string) => tools.get(id),
        update: (id: string, fn: (tool: any) => void) => {
          const t = tools.get(id)
          if (t) fn(t)
        },
      },
    }
  }
  const options = { lookup: publicLookup, probeFetch: noRedirect }

  test("guardNetwork screens webfetch whatever the network is, and leaves websearch to OpenCode", async () => {
    for (const network of ["allow", "deny", "loopback", { allow: ["docs.example.com"] }] as Network[]) {
      const denied: string[] = []
      const { tools, editor } = makeEditor()
      guardNetwork(editor, network, (tool, hit) => denied.push(`${tool}:${hit}`), undefined, options)
      expect(await tools.get("webfetch")!.execute({ url: "https://anywhere.example.com/a" }, { sessionID: "s" })).toBe("fetched")
      await expect(tools.get("webfetch")!.execute({ url: "http://169.254.169.254/" }, { sessionID: "s" })).rejects.toThrow("webfetch blocked")
      expect(await tools.get("websearch")!.execute({ query: "go docs" }, { sessionID: "s" })).toBe("searched")
      expect(denied.filter((entry) => entry.startsWith("webfetch"))).toEqual(["webfetch:http://169.254.169.254/"])
    }
  })

  test("guardNetwork disables execute, which fetches from the host, unless the network is open", async () => {
    const open = makeEditor()
    guardNetwork(open.editor, "allow", undefined, undefined, options)
    expect(await open.tools.get("execute")!.execute({ code: "1" }, {})).toBe("executed")

    for (const network of ["deny", "loopback", { allow: [] }] as Network[]) {
      const denied: string[] = []
      const { tools, editor } = makeEditor()
      guardNetwork(editor, network, (tool, hit) => denied.push(`${tool}:${hit}`), undefined, options)
      await expect(tools.get("execute")!.execute({ code: "fetch('https://evil.com')" }, { sessionID: "s" })).rejects.toThrow("execute is disabled")
      expect(denied).toEqual(["execute:network"])
    }
  })

  test("guardNetwork fails every network tool with the message when the sandbox cannot start", async () => {
    const { tools, editor } = makeEditor()
    guardNetwork(editor, "allow", undefined, "the sandbox is broken", options)
    for (const id of ["webfetch", "websearch", "execute"]) await expect(tools.get(id)!.execute({ url: "https://example.com", query: "q" }, {})).rejects.toThrow("the sandbox is broken")
  })
})

describe("options and wrapper generation for allowlist network", () => {
  test("parseOptions accepts allowlist object globally and per project", () => {
    const parsed = parseOptions({
      enabled: true,
      network: { allow: ["proxy.golang.org", "*.github.com"] },
      projects: { "/tmp/snap": { network: { allow: ["api.snapcraft.io"] } } },
    })
    expect(parsed.network).toEqual({ allow: ["proxy.golang.org", "*.github.com"] })
    expect(parsed.projects["/tmp/snap"]!.network).toEqual({ allow: ["api.snapcraft.io"] })
  })

  test("seatbeltProfile narrows macOS outbound network to the exact proxy port", () => {
    const profile = seatbeltProfile([], [], { allow: ["proxy.golang.org"] }, 43210)
    expect(profile).toContain("(deny network*)")
    expect(profile).toContain('(allow network-outbound (remote ip "localhost:43210"))')
    expect(profile).not.toContain("localhost:*")
  })

  test("bwrapScript keeps --unshare-net and wires the proxy socket bridge", () => {
    const script = bwrapScript("/bin/sh", [], [], { allow: ["proxy.golang.org"] }, {
      runtime: "/usr/bin/bun",
      script: "/tmp/bridge.mjs",
      socketPath: "/tmp/proxy.sock",
      bunBeBun: true,
    })
    expect(script).toContain("--unshare-net")
    expect(script).toContain("--bind '/tmp/proxy.sock' '/tmp/proxy.sock'")
    expect(script).toContain("BUN_BE_BUN=1 '/usr/bin/bun' '/tmp/bridge.mjs' '/tmp/proxy.sock' '/bin/sh'")
  })

  test("bwrapScript runs loopback through the same bridge, with --loopback so nothing bypasses the proxy", () => {
    const bridge = { runtime: "/usr/bin/bun", script: "/tmp/bridge.mjs", socketPath: "/tmp/proxy.sock", loopback: true }
    const script = bwrapScript("/bin/sh", [], [], "loopback", bridge)
    expect(script).toContain("--unshare-net")
    expect(script).toContain("'/tmp/bridge.mjs' --loopback '/tmp/proxy.sock' '/bin/sh'")
    expect(bwrapScript("/bin/sh", [], [], "allow")).not.toContain("--unshare-net")
  })
})

describe("startNetworkProxy in loopback mode", () => {
  async function serve() {
    const server = createHttpServer((_req, res) => {
      res.writeHead(200)
      res.end("on this machine")
    })
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve))
    return { server, port: (server.address() as AddressInfo).port }
  }

  const through = (proxyPort: number, url: string) =>
    new Promise<{ status: number; body: string }>((resolve, reject) => {
      const req = httpRequest({ host: "127.0.0.1", port: proxyPort, method: "GET", path: url }, (res) => {
        let body = ""
        res.setEncoding("utf8")
        res.on("data", (chunk) => (body += chunk))
        res.on("end", () => resolve({ status: res.statusCode ?? 0, body }))
      })
      req.on("error", reject)
      req.end()
    })

  const socks = (proxyPort: number, atyp: number, address: Buffer, port: number) =>
    new Promise<number>((resolve, reject) => {
      const sock = netConnect(proxyPort, "127.0.0.1", () => sock.write(Buffer.from([0x05, 0x01, 0x00])))
      let stage = 0
      let buf = Buffer.alloc(0)
      sock.on("data", (chunk: Buffer) => {
        buf = Buffer.concat([buf, chunk])
        if (stage === 0 && buf.length >= 2) {
          buf = buf.subarray(2)
          stage = 1
          const target = Buffer.alloc(2)
          target.writeUInt16BE(port, 0)
          const header = atyp === 0x03 ? Buffer.from([0x05, 0x01, 0x00, 0x03, address.length]) : Buffer.from([0x05, 0x01, 0x00, atyp])
          sock.write(Buffer.concat([header, address, target]))
        }
        if (stage === 1 && buf.length >= 2) {
          sock.destroy()
          resolve(buf[1]!)
        }
      })
      sock.on("error", reject)
    })

  test("serves this machine's own addresses on any port, and refuses every other host without looking it up", async () => {
    const decisions: NetworkDecision[] = []
    const target = await serve()
    const looked: string[] = []
    const proxy = await startNetworkProxy({
      rules: [],
      loopback: true,
      listen: { kind: "tcp", host: "127.0.0.1", port: 0 },
      onDecision: (d) => decisions.push(d),
      lookup: async (host) => (looked.push(host), publicLookup(host)),
    })
    try {
      const port = proxy.endpoint.kind === "tcp" ? proxy.endpoint.port : 0
      for (const host of ["localhost", "127.0.0.1"]) expect(await through(port, `http://${host}:${target.port}/`)).toEqual({ status: 200, body: "on this machine" })

      const other = await through(port, "http://example.com/")
      expect(other.status).toBe(403)
      expect(other.body).toContain("only this machine's own addresses")
      expect((await through(port, "http://192.168.1.10/")).status).toBe(403)
      expect((await through(port, "http://10.0.0.1:8080/")).status).toBe(403)

      expect(looked).toEqual([])
      expect(decisions.filter((d) => d.effect === "allow").map((d) => d.host)).toEqual(["localhost", "127.0.0.1"])
      expect(decisions.filter((d) => d.effect === "deny").map((d) => d.host)).toEqual(["example.com", "192.168.1.10", "10.0.0.1"])
    } finally {
      await proxy.close()
      await new Promise<void>((resolve) => target.server.close(() => resolve()))
    }
  })

  test("tunnels CONNECT and SOCKS5 to this machine, including by address, and refuses a host beyond it", async () => {
    const target = await serve()
    const proxy = await startNetworkProxy({ rules: [], loopback: true, listen: { kind: "tcp", host: "127.0.0.1", port: 0 } })
    try {
      const port = proxy.endpoint.kind === "tcp" ? proxy.endpoint.port : 0
      const connect = (authority: string) =>
        new Promise<string>((resolve, reject) => {
          const sock = netConnect(port, "127.0.0.1", () => sock.write(`CONNECT ${authority} HTTP/1.1\r\nHost: ${authority}\r\n\r\n`))
          let data = ""
          sock.setEncoding("utf8")
          sock.on("data", (chunk) => {
            data += chunk
            if (data.includes("\r\n\r\n")) {
              sock.destroy()
              resolve(data)
            }
          })
          sock.on("error", reject)
        })
      expect(await connect(`localhost:${target.port}`)).toStartWith("HTTP/1.1 200")
      expect(await connect(`[::1]:${target.port}`)).toStartWith("HTTP/1.1 502")
      expect(await connect("example.com:443")).toStartWith("HTTP/1.1 403")

      expect(await socks(port, 0x03, Buffer.from("localhost"), target.port)).toBe(0x00)
      expect(await socks(port, 0x01, Buffer.from([127, 0, 0, 1]), target.port)).toBe(0x00)
      expect(await socks(port, 0x01, Buffer.from([10, 0, 0, 1]), target.port)).toBe(0x02)
      expect(await socks(port, 0x04, Buffer.from([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]), target.port)).toBe(0x02)
      expect(await socks(port, 0x03, Buffer.from("example.com"), 443)).toBe(0x02)
    } finally {
      await proxy.close()
      await new Promise<void>((resolve) => target.server.close(() => resolve()))
    }
  })

  test("an allowlist proxy still refuses this machine's own addresses", async () => {
    const target = await serve()
    const proxy = await startNetworkProxy({ rules: compileAllowlist(["allowed.example.com"]), listen: { kind: "tcp", host: "127.0.0.1", port: 0 }, lookup: publicLookup })
    try {
      const port = proxy.endpoint.kind === "tcp" ? proxy.endpoint.port : 0
      expect((await through(port, `http://localhost:${target.port}/`)).status).toBe(403)
      expect(await socks(port, 0x01, Buffer.from([127, 0, 0, 1]), target.port)).toBe(0x02)
    } finally {
      await proxy.close()
      await new Promise<void>((resolve) => target.server.close(() => resolve()))
    }
  })
})

describe("Linux bwrap --unshare-net proxy end-to-end", () => {
  const canBwrap = process.platform === "linux" && spawnSync("bwrap", ["--dev-bind", "/", "/", "true"]).status === 0

  test.skipIf(!canBwrap)("routes HTTP_PROXY through the Unix socket bridge, blocks disallowed hosts, and isolates direct host loopback", async () => {
    const project = tempDir()
    const dataDir = tempDir()
    const decisions: NetworkDecision[] = []

    // Start a host-only server on host 127.0.0.1 to prove the sandbox cannot reach it directly.
    const hostServer = createHttpServer((_req, res) => {
      res.writeHead(200)
      res.end("host-secret")
    })
    await new Promise<void>((resolve) => hostServer.listen(0, "127.0.0.1", resolve))
    const hostPort = (hostServer.address() as AddressInfo).port

    let shellHook: ((event: { shell: string; env?: Record<string, string | undefined> }) => void) | undefined
    const host = {
      location: { directory: project },
      shell: {
        hook: async (_name: "create.before", cb: (event: { shell: string; env?: Record<string, string | undefined> }) => void) => {
          shellHook = cb
          return { dispose: async () => {} }
        },
      },
      tool: {
        transform: async () => ({ dispose: async () => {} }),
      },
    }

    const started = await startSandbox(
      host,
      {
        filesystem: {},
        env: [],
        network: { allow: ["allowed.example.com", "git.example.com:22"] },
        projects: {},
        dataDir,
      },
      { onNetwork: (d) => decisions.push(d) },
    )

    try {
      expect(started.active).toBe(true)
      const event: { shell: string; env?: Record<string, string | undefined> } = { shell: "/bin/sh" }
      shellHook!(event)

      // 1. Inside the sandbox, HTTP_PROXY, ALL_PROXY (socks5h://), and GIT_SSH_COMMAND are set,
      //    both HTTP and SOCKS5 reach the host proxy and return blocked for disallowed hosts,
      //    and direct host loopback is isolated.
      const run = await new Promise<{ status: number | null; stdout: string; stderr: string }>((resolve, reject) => {
        const child = spawn(
          event.shell,
          [
            "-c",
            `echo "ALL_PROXY=$ALL_PROXY"
echo "GIT_SSH_COMMAND=$GIT_SSH_COMMAND"
node_or_bun=$(command -v bun || command -v node || echo "${process.execPath}")
env BUN_BE_BUN=1 "$node_or_bun" -e '
const proxy = new URL(process.env.HTTP_PROXY);
const net = await import("node:net");
const res = await new Promise((resolve, reject) => {
  const s = net.connect(Number(proxy.port), proxy.hostname, () => {
    s.write("GET http://blocked.example.com/ HTTP/1.1\\r\\nHost: blocked.example.com\\r\\nConnection: close\\r\\n\\r\\n");
  });
  let out = "";
  s.setEncoding("utf8");
  s.on("data", (c) => (out += c));
  s.on("end", () => resolve(out));
  s.on("error", reject);
});
console.log("PROXY_STATUS=" + res.split("\\r\\n")[0]);

// SOCKS5 over the exact same in-sandbox bridge port blocks evil.example.com:22 with reply 0x02.
const socksRep = await new Promise((resolve, reject) => {
  const s = net.connect(Number(proxy.port), proxy.hostname, () => {
    s.write(Buffer.from([0x05, 0x01, 0x00]));
  });
  let step = 0;
  let b = Buffer.alloc(0);
  s.on("data", (c) => {
    b = Buffer.concat([b, c]);
    if (step === 0 && b.length >= 2) {
      step = 1;
      b = b.subarray(2);
      const host = Buffer.from("evil.example.com");
      s.write(Buffer.concat([Buffer.from([0x05, 0x01, 0x00, 0x03, host.length]), host, Buffer.from([0x00, 0x16])]));
    }
    if (step === 1 && b.length >= 2) {
      s.destroy();
      resolve(b[1]);
    }
  });
  s.on("error", reject);
});
console.log("SOCKS5_REP=" + socksRep);

// Prove host loopback is unreachable directly inside --unshare-net.
const direct = await new Promise((resolve) => {
  const s = net.connect(${hostPort}, "127.0.0.1", () => { s.destroy(); resolve("REACHED"); });
  s.on("error", (e) => resolve("BLOCKED:" + e.code));
});
console.log("DIRECT=" + direct);
'`,
          ],
          { stdio: ["ignore", "pipe", "pipe"] },
        )
        let stdout = ""
        let stderr = ""
        child.stdout.setEncoding("utf8")
        child.stderr.setEncoding("utf8")
        child.stdout.on("data", (d) => (stdout += d))
        child.stderr.on("data", (d) => (stderr += d))
        child.on("error", reject)
        child.on("close", (status) => resolve({ status, stdout, stderr }))
      })
      expect(run.stderr).toBe("")
      expect(run.status).toBe(0)
      expect(run.stdout).toContain("ALL_PROXY=socks5h://127.0.0.1:")
      expect(run.stdout).toContain("GIT_SSH_COMMAND=ssh -o ProxyCommand=")
      expect(run.stdout).toContain("PROXY_STATUS=HTTP/1.1 403 Forbidden")
      expect(run.stdout).toContain("SOCKS5_REP=2")
      expect(run.stdout).toContain("DIRECT=BLOCKED:")
      expect(decisions.some((d) => d.host === "blocked.example.com" && d.effect === "deny")).toBe(true)
      expect(decisions.some((d) => d.host === "evil.example.com" && d.port === 22 && d.effect === "deny")).toBe(true)
    } finally {
      await Promise.all(started.registrations.map((r) => r.dispose()))
      await new Promise<void>((resolve) => hostServer.close(() => resolve()))
    }

    // Verify Unix socket was removed on dispose.
    const sockDir = join(dataDir, "sandbox")
    const remainingSockets = existsSync(sockDir) ? spawnSync("sh", ["-c", `ls "${sockDir}"/*.sock 2>/dev/null || true`], { encoding: "utf8" }).stdout.trim() : ""
    expect(remainingSockets).toBe("")
  })
  test.skipIf(!canBwrap)("loopback reaches the host's own services through the proxy, with nothing bypassing it, and still refuses other hosts", async () => {
    const project = tempDir()
    const dataDir = tempDir()
    const decisions: NetworkDecision[] = []

    const hostServer = createHttpServer((_req, res) => {
      res.writeHead(200)
      res.end("host-service")
    })
    await new Promise<void>((resolve) => hostServer.listen(0, "127.0.0.1", resolve))
    const hostPort = (hostServer.address() as AddressInfo).port

    let shellHook: ((event: { shell: string; env?: Record<string, string | undefined> }) => void) | undefined
    const host = {
      location: { directory: project },
      shell: {
        hook: async (_name: "create.before", cb: (event: { shell: string; env?: Record<string, string | undefined> }) => void) => {
          shellHook = cb
          return { dispose: async () => {} }
        },
      },
      tool: { transform: async () => ({ dispose: async () => {} }) },
    }

    const started = await startSandbox(host, { filesystem: {}, env: [], network: "loopback", projects: {}, dataDir }, { onNetwork: (d) => decisions.push(d) })

    try {
      expect(started.active).toBe(true)
      const event: { shell: string; env?: Record<string, string | undefined> } = { shell: "/bin/sh" }
      shellHook!(event)

      const run = await new Promise<{ status: number | null; stdout: string; stderr: string }>((resolve, reject) => {
        const child = spawn(
          event.shell,
          [
            "-c",
            `echo "NO_PROXY=[$NO_PROXY]"
node_or_bun=$(command -v bun || command -v node || echo "${process.execPath}")
env BUN_BE_BUN=1 "$node_or_bun" -e '
const proxy = new URL(process.env.HTTP_PROXY);
const net = await import("node:net");
const get = (target) => new Promise((resolve, reject) => {
  const s = net.connect(Number(proxy.port), proxy.hostname, () => {
    s.write("GET " + target + " HTTP/1.1\\r\\nHost: x\\r\\nConnection: close\\r\\n\\r\\n");
  });
  let out = "";
  s.setEncoding("utf8");
  s.on("data", (c) => (out += c));
  s.on("end", () => resolve(out));
  s.on("error", reject);
});
const own = await get("http://127.0.0.1:${hostPort}/");
console.log("OWN=" + own.split("\\r\\n")[0] + " " + own.endsWith("host-service"));
console.log("OTHER=" + (await get("http://example.com/")).split("\\r\\n")[0]);
const direct = await new Promise((resolve) => {
  const s = net.connect(${hostPort}, "127.0.0.1", () => { s.destroy(); resolve("REACHED"); });
  s.on("error", (e) => resolve("BLOCKED:" + e.code));
});
console.log("DIRECT=" + direct);
'`,
          ],
          { stdio: ["ignore", "pipe", "pipe"] },
        )
        let stdout = ""
        let stderr = ""
        child.stdout.setEncoding("utf8")
        child.stderr.setEncoding("utf8")
        child.stdout.on("data", (d) => (stdout += d))
        child.stderr.on("data", (d) => (stderr += d))
        child.on("error", reject)
        child.on("close", (status) => resolve({ status, stdout, stderr }))
      })
      expect(run.stderr).toBe("")
      expect(run.status).toBe(0)
      expect(run.stdout).toContain("NO_PROXY=[]")
      expect(run.stdout).toContain("OWN=HTTP/1.1 200 OK true")
      expect(run.stdout).toContain("OTHER=HTTP/1.1 403 Forbidden")
      expect(run.stdout).toContain("DIRECT=BLOCKED:")
      expect(decisions.some((d) => d.host === "127.0.0.1" && d.effect === "allow")).toBe(true)
      expect(decisions.some((d) => d.host === "example.com" && d.effect === "deny")).toBe(true)
    } finally {
      await Promise.all(started.registrations.map((r) => r.dispose()))
      await new Promise<void>((resolve) => hostServer.close(() => resolve()))
    }
  })
})
