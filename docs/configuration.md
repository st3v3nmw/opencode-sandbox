# Configuration

`opencode-sandbox` is configured inside the `plugins` array of your OpenCode config file (such as `~/.config/opencode/opencode.jsonc` or a project-local `opencode.jsonc`).

## Full example

```jsonc
{
  "plugins": [
    {
      "package": "@st3v3nmw/opencode-sandbox",
      "options": {
        "network": {
          "allow": ["proxy.golang.org", "sum.golang.org", "*.github.com"]
        },
        "filesystem": {
          "~/.aws": "deny",
          "${project}/.env": "read-write"
        },
        "env": ["AWS_*", "SSH_AUTH_SOCK"],
        "projects": {
          "~/work/deploy-tools": {
            "network": "deny",
            "filesystem": { "~/.kube/config": "read-only" },
            "env": ["DEPLOY_*"]
          }
        },
        "dataDir": "~/.local/state/opencode-sandbox"
      }
    }
  ]
}
```

## Sandbox options

| Key | Type | Default | Notes |
| --- | --- | --- | --- |
| `filesystem` | `{ [path]: "deny" \| "read-only" \| "read-write" }` | `{}` | Adds to the default policy. See [Sandbox](sandbox.md#customizing-filesystem-rules-filesystem-and-projects). |
| `env` | `string[]` | `[]` | Names or `*` patterns that commands do not inherit. Nothing is dropped unless listed. A project's entries add to the global ones. |
| `network` | `"allow"` \| `"deny"` \| `{ allow: string[] }` | `"allow"` | What shell commands, `webfetch`, `websearch` and `execute` may reach. Allowlist entries are hosts, or the groups `@loopback`, `@private` and `@link-local`. See [Network isolation](sandbox.md#network-isolation-network). |
| `projects` | `{ [directory]: { filesystem?, env?, network? } }` | `{}` | Overrides for the deepest directory that encloses the project. |

`webfetch` and `websearch` follow `network`: an open network lets them through, an allowlist holds `webfetch` to its entries and refuses `websearch`, and `deny` refuses both. OpenCode's permission rules apply on top.

## Data directory

| Key | Type | Default | Notes |
| --- | --- | --- | --- |
| `dataDir` | `string` | `~/.local/state/opencode-sandbox` | Holds sandbox policy snapshots and sandbox wrapper scripts. |

`dataDir` accepts `~` and path variables (`${home}`, `${config}`, `${data}`, `${state}`, `${cache}`, `${temp}`). It cannot use `${project}` or `${plugin}`. A relative `dataDir` resolves against the project directory OpenCode opened.

## Path variables

Path variables work in `filesystem`, `projects` keys, and `dataDir` (with the restrictions noted):

| Variable | Resolves to |
| --- | --- |
| `${project}` | Project directory OpenCode opened (`filesystem` only) |
| `${home}` | User home directory (`os.homedir()`) |
| `${config}` | `$XDG_CONFIG_HOME` or `~/.config` |
| `${data}` | `$XDG_DATA_HOME` or `~/.local/share` |
| `${state}` | `$XDG_STATE_HOME` or `~/.local/state` |
| `${cache}` | `$XDG_CACHE_HOME` or `~/.cache` |
| `${temp}` | System temp directory (`os.tmpdir()`) |
| `${plugin}` | Effective `dataDir` (`filesystem` only) |

Leading `~` and `~/` expand to `${home}`. Relative paths in `filesystem` resolve from `${project}`.

## Designing your OpenCode `permissions`

OpenCode evaluates `permissions` top to bottom and **the last matching rule wins**. The plugin never answers a permission request, so a rule that ends in `ask` waits for you. With the sandbox as the boundary, allow everything and deny the few things a run should never do:

```jsonc
"permissions": [
  { "action": "*", "resource": "*", "effect": "allow" },
  { "action": "shell", "resource": "git push *", "effect": "deny" },
  { "action": "shell", "resource": "sudo *", "effect": "deny" },
  { "action": "shell", "resource": "rm -rf *", "effect": "deny" }
]
```

A prefix rule on a shell command is a convenience that gives the agent a clear error, not a barrier, since a command can be written another way. The filesystem, environment and network limits are what hold.

Allow `webfetch` for the sites you want fetched in your permission rules. The network policy decides which of them it can reach.

## From opencode-unattended

This plugin continues `opencode-unattended`, minus its permission judge. To move over, change the plugin's `package` to `@st3v3nmw/opencode-sandbox`, then:

- Delete `judge`, and the `OPENCODE_UNATTENDED_API_KEY` variable that fed it. The plugin no longer decides permissions.
- Move the keys of `sandbox` up to `options`, and the keys of each `projects[dir].sandbox` up to `projects[dir]`.
- Delete `webfetch` and `websearch` from `network` mappings. Both follow `network` now.
- Replace `"network": "loopback"` with `{ "allow": ["@loopback"] }`, which can also list hosts.
- Replace `auditDir` with `dataDir`. The audit log and `auditLog` are gone.
- Credential-named variables, key-shaped values and `SSH_AUTH_SOCK` are no longer dropped by default, and `!NAME` is gone. List what you want dropped in `env`, as in [Recommended configuration](recommended.md).
- The `~/.cargo`, `~/.rustup`, `~/.nvm`, `~/go/pkg` and uv paths are no longer open by default. Add them from the same page.
- Replace `ask` rules with `allow` or `deny`. The `opencode-unattended suggest` command and the `suggest-allow-rules` skill have no counterpart here.
