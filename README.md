# opencode-sandbox

An OS sandbox for OpenCode, so your agent can keep working while you are away.

When a tool call matches an `ask` rule, OpenCode pauses and waits for you. Setting everything to `allow` removes the pause but leaves nothing checked. This plugin makes that safe to do: shell commands run inside `sandbox-exec` on macOS or `bubblewrap` on Linux, OpenCode's file tools obey the same filesystem policy, and a filtering proxy limits the network. Permissions allow everything except a short deny list, and the sandbox is the boundary.

## Quick start

Requires OpenCode 2.x (`@opencode/plugin >=2.3.0 <3`) and Bun 1.2+. On Linux, install `bubblewrap`.

1. **Add the plugin** to your OpenCode config (for example `~/.config/opencode/opencode.jsonc`). OpenCode fetches it from npm on the next start. Every option is optional:

```jsonc
{
  "plugins": [
    {
      "package": "@st3v3nmw/opencode-sandbox",
      "options": {
        "network": { "allow": ["proxy.golang.org", "sum.golang.org"] }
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

## What it does

- **Filesystem:** everything is denied except system paths, your project, scratch and cache directories, `$PATH` directories and git settings. Your home directory is closed, and so are `.env` files in the project. OpenCode's own configuration is read-only.
- **Environment:** commands inherit your environment, except the variables `env` names.
- **Network:** `allow`, `deny`, or a host allowlist enforced by a filtering proxy. An allowlist can open this machine's own addresses and the private ranges with the groups `@loopback` and `@private`.
- **`webfetch`, `websearch`:** they follow the network policy. An open network lets them through, an allowlist holds `webfetch` to its entries and refuses `websearch`, and `deny` refuses both.
- **Failure:** if the sandbox cannot start, shell commands and guarded file tools are refused, not run unconfined.

The plugin holds no opinion about your credentials or your toolchains. It scrubs no environment variables and opens no language caches until you say so. [Recommended configuration](docs/recommended.md) has the lists to start from.

## Documentation

- [Configuration](docs/configuration.md): the option reference, path variables, and moving from earlier versions.
- [Sandbox](docs/sandbox.md): the default filesystem policy, precedence, environment, network modes, the file-tool guard, platform details, and troubleshooting.
- [Recommended configuration](docs/recommended.md): environment variables to drop, and paths for Go, Rust, Node and Python.
- [CLI](docs/cli.md): the `policy` command, and installing the CLI.
