# Configuration

`opencode-sandbox` is configured inside the `plugins` array of your OpenCode config file (such as `~/.config/opencode/opencode.jsonc` or a project-local `opencode.jsonc`).

Unknown keys under `options`, `auditLog` and `projects` are rejected at startup so a misspelled option never fails open. A key from an earlier version (`judge`, `sandbox`, `auditDir`) is rejected with a note on what replaced it.

## Full example

```jsonc
{
  "plugins": [
    {
      "package": "@st3v3nmw/opencode-sandbox",
      "options": {
        "enabled": true,
        "network": {
          "allow": ["proxy.golang.org", "sum.golang.org", "*.github.com"]
        },
        "filesystem": {
          "~/.aws": "deny",
          "${project}/.env": "read-write"
        },
        "env": ["AWS_*", "!SSH_AUTH_SOCK"],
        "projects": {
          "~/work/deploy-tools": {
            "network": "deny",
            "filesystem": { "~/.kube/config": "read-only" },
            "env": ["!DEPLOY_TOKEN"]
          }
        },
        "auditLog": { "enabled": true },
        "dataDir": "~/.local/state/opencode-sandbox"
      }
    }
  ]
}
```

## Sandbox options

| Key | Type | Default | Notes |
| --- | --- | --- | --- |
| `enabled` | `boolean` | `false` | Turns the sandbox on. Off, the plugin does nothing except clear a stale policy snapshot for the project. |
| `filesystem` | `{ [path]: "deny" \| "read-only" \| "read-write" }` | `{}` | Adds to the default policy. See [Sandbox](sandbox.md#customizing-filesystem-rules-filesystem-and-projects). |
| `env` | `string[]` | `[]` | Names or `*` patterns that commands do not inherit, and `!NAME` to keep one the defaults would drop. |
| `network` | `"allow"` \| `"deny"` \| `"loopback"` \| `{ allow: string[] }` | `"allow"` | What shell commands may reach. See [Network isolation](sandbox.md#network-isolation-network). |
| `projects` | `{ [directory]: { filesystem?, env?, network? } }` | `{}` | Overrides for the deepest directory that encloses the project. |

`webfetch` and `websearch` are not options here. OpenCode's permission rules allow or deny them, and the plugin screens `webfetch` for private addresses whatever `network` says.

## Audit log and data directory

| Key | Type | Default | Notes |
| --- | --- | --- | --- |
| `auditLog.enabled` | `boolean` | `true` | Setting `false` stops the plugin writing the audit log of what the sandbox refused. |
| `dataDir` | `string` | `~/.local/state/opencode-sandbox` | Holds the audit log, sandbox policy snapshots, and sandbox wrapper scripts. |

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

Allow `webfetch` for the sites you want fetched, or all of them, and keep `websearch` as you prefer. The plugin refuses private addresses for `webfetch` either way.

## From opencode-unattended

This plugin continues `opencode-unattended`, minus its permission judge. To move over, change the plugin's `package` to `@st3v3nmw/opencode-sandbox`, then:

- Delete `judge`, and the `OPENCODE_UNATTENDED_API_KEY` variable that fed it. The plugin no longer decides permissions.
- Move the keys of `sandbox` up to `options`, and the keys of each `projects[dir].sandbox` up to `projects[dir]`.
- Delete `webfetch` and `websearch` from `network` mappings, and allow or deny those tools in `permissions`.
- Replace `auditDir` with `dataDir` and `auditLog.enabled`.
- Replace `ask` rules with `allow` or `deny`. The `opencode-unattended suggest` command and the `suggest-allow-rules` skill have no counterpart here.
- Move `~/.local/state/opencode-unattended` to `~/.local/state/opencode-sandbox` if you want to keep your audit history.
