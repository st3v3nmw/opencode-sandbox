# opencode-sandbox

An OS sandbox for OpenCode, so your agent can keep working while you are away.

When a tool call matches an `ask` rule, OpenCode pauses and waits for you. Setting everything to `allow` removes the pause but leaves nothing checked. This plugin makes that safe to do: shell commands run inside `sandbox-exec` on macOS or `bubblewrap` on Linux, OpenCode's file tools obey the same filesystem policy, and a filtering proxy limits the network. Permissions allow everything except a short deny list, and the sandbox is the boundary.

## Quick start

Requires OpenCode 2.x (`@opencode/plugin >=2.3.0 <3`) and Bun 1.2+. On Linux, install `bubblewrap`.

1. **Add the plugin** to your OpenCode config (for example `~/.config/opencode/opencode.jsonc`). OpenCode fetches it from npm on the next start:

```jsonc
{
  "plugins": [
    {
      "package": "@st3v3nmw/opencode-sandbox",
      "options": {
        "enabled": true,
        "network": { "allow": ["proxy.golang.org", "sum.golang.org"] },
        "filesystem": { "${project}/.env": "read-write" },
        "env": ["AWS_*", "!SSH_AUTH_SOCK"]
      }
    }
  ]
}
```

2. **Let permissions allow everything, and deny what a run must never do.** The last matching rule wins:

```jsonc
"permissions": [
  { "action": "*", "resource": "*", "effect": "allow" },
  { "action": "shell", "resource": "git push *", "effect": "deny" },
  { "action": "shell", "resource": "sudo *", "effect": "deny" },
  { "action": "shell", "resource": "rm -rf *", "effect": "deny" }
]
```

Shell prefix rules give the agent a clear error but are not a barrier, since a command can be written another way. The sandbox is what holds.

## What the sandbox does

- Shell commands run inside `sandbox-exec` on macOS or `bubblewrap` on Linux, and OpenCode's file tools (`read`, `glob`, `grep`, `write`, `edit`, `patch`) enforce the same filesystem policy.
- Everything is denied by default except system libraries and tools, your project directory, scratch and cache directories, and your repository's `.git` directories (with git hooks and config kept read-only). Your home directory, `.env` files (except `.env.example`, `.env.sample`, `.env.template`, `.env.test`), and OpenCode's data directory are denied, and project OpenCode configs are read-only.
- Credential-like environment variables, key-shaped values, and `SSH_AUTH_SOCK` are scrubbed before commands run. `env` adds names, or keeps one with `!NAME`.
- `network` is `allow`, `deny`, `loopback`, or a host allowlist enforced by a filtering HTTP/CONNECT and SOCKS5 proxy that also blocks private addresses and DNS rebinding.
- `webfetch` runs inside OpenCode, outside the sandbox, so the plugin screens its URLs and redirects for loopback, private and cloud-metadata addresses. Which sites it may fetch is up to your permission rules, and so is `websearch`.
- If the sandbox cannot start (missing `bubblewrap`, restricted Linux user namespaces, or OpenCode started in `$HOME`), it fails closed: shell commands and guarded file tools are refused with a diagnostic and a suggested fix.

See [Sandbox](docs/sandbox.md) for the default path list, precedence rules, Linux and macOS differences, loopback on Linux, and the `grep` and `.env` behavior.

## Audit log and CLI

What the sandbox refuses, and every connection through its proxy, goes to a local monthly JSONL log under `~/.local/state/opencode-sandbox`. Install the CLI with `bun add -g @st3v3nmw/opencode-sandbox`, or run it with `bunx @st3v3nmw/opencode-sandbox`.

```
$ opencode-sandbox stats --since 30d --top
ACTION       REQUESTS      ALLOWED       DENIED
network             5        80.0%        20.0%
read                1         0.0%       100.0%
TOTAL               6    66.7% (4)    33.3% (2)

MONTH     REQUESTS       DENIED
Dec 2026         6    33.3% (2)

top refusals:
     1  network evil.example.com:443
     1  read /work/api/.env
```

`opencode-sandbox policy` prints the effective sandbox policy, network mode, and dropped environment variables for each project. See [CLI and audit log](docs/cli-and-audit.md).

## Options summary

| Option | Default | Description |
| --- | --- | --- |
| `enabled` | `false` | Turns the sandbox on |
| `filesystem` | `{}` | A level (`deny`, `read-only`, `read-write`) for each path or pattern, added to the defaults |
| `env` | `[]` | Variable names or patterns commands do not inherit, and `!NAME` to keep one |
| `network` | `"allow"` | `"allow"`, `"deny"`, `"loopback"`, or `{ "allow": ["host", "*.domain"] }` |
| `projects` | `{}` | Per-directory `filesystem`, `env` and `network` overrides |
| `auditLog.enabled` | `true` | Write the audit log |
| `dataDir` | `~/.local/state/opencode-sandbox` | Audit log, policy snapshots, and sandbox wrapper scripts |

Unknown option keys are rejected at startup so typos never fail open.

## Documentation

- [Configuration](docs/configuration.md): the option reference, path variables, permission rule ordering, and moving from earlier versions.
- [Sandbox](docs/sandbox.md): default filesystem policy, precedence rules, environment scrubbing, network modes, SSRF screening, the file-tool guard, Linux and macOS details, and troubleshooting.
- [CLI and audit log](docs/cli-and-audit.md): `stats`, `policy`, the audit log schema, and sanitization.
