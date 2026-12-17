# Sandbox

OpenCode's permission rules decide whether a request may run. The sandbox sets hard OS boundaries on what a request that runs can reach, so a wrong rule or a confused agent costs little. Run OpenCode with `"*"` allowed and a short deny list, and let the sandbox be the boundary.

The sandbox is on whenever the plugin is loaded. To turn it off, remove the plugin from your OpenCode config.

## Architecture and threat model

The sandbox acts in two places:

1. **Shell wrapper**: Every `shell` tool execution is wrapped in `/usr/bin/sandbox-exec` (macOS Seatbelt) or `bwrap` (Linux bubblewrap) via a generated script in `<dataDir>/sandbox/`.
2. **File-tool guard**: Because OpenCode's built-in file tools (`read`, `glob`, `grep`, `write`, `edit`, `patch`) run inside the OpenCode process rather than a subshell, the plugin wraps them to enforce the same filesystem policy before execution.

If the sandbox cannot start, it **fails closed**: every shell command and guarded file tool throws an error instructing the agent to stop, report the cause, and propose the specific fix. Starting OpenCode in `$HOME` (or a directory containing `$HOME`, such as `/`) is also refused, because making `${project}` writable would open your entire home directory.

## Default filesystem policy

The default policy denies `/` and opens only what programs need to run:

- **Read-write:** your project (`${project}`), scratch and cache directories (`${temp}`, `/tmp`, `${cache}`), the project's git directories (linked worktrees and submodules included, but never a `~/.git` dotfiles repository), the template env files (`.env.example`, `.env.sample`, `.env.template`, `.env.test`), and standard devices.
- **Read-only:** system paths, the directories on `$PATH`, git settings (`~/.gitconfig`, `${config}/git`, `~/.ssh/config`, and the global includes and ignore file), git hooks and config inside project repositories so a command cannot plant a hook that runs later, and OpenCode's own configuration and plugin state.
- **Denied:** everything else, including your home directory, `.env` files in the project (except the four templates), and OpenCode's data directory (except `tool-output`, which the agent is sent to read).

Language toolchains and their caches, such as `~/.cargo` or `~/go/pkg`, are not open. [Recommended configuration](recommended.md) lists the paths to add. Run `opencode-sandbox policy` after starting OpenCode in a project to see the exact resolved list, in precedence order.

## Customizing filesystem rules (`filesystem` and `projects`)

`filesystem` maps paths or patterns to `"deny"`, `"read-only"`, or `"read-write"`:

```jsonc
"options": {
  "filesystem": {
    "${project}/.env": "read-write",
    "~/shared-docs": "read-only",
    "${project}/secrets/**": "deny"
  }
}
```

### Wildcards

- `*` matches any characters within a single path segment.
- `?` matches a single character within a path segment.
- `**` matches zero or more directory segments and must be a whole segment (for example `${project}/**/.env`, never `a**b`). A trailing `/**` is redundant because every entry already covers paths beneath it.

### Precedence rules

When multiple entries match a path, the winner is chosen in this order:

1. **More named segments** (excluding `**`, so `${project}/.env` and `${project}/**/.env` tie on segment count).
2. **More plain (non-wildcard) segments** (so `${project}/.env` beats `${project}/**/.env`).
3. **Later layer**: `default` < `config` (`filesystem`) < `project` (`projects[dir].filesystem`).
4. **Stricter level**: `read-write` < `read-only` < `deny`.

### Per-project overrides (`projects`)

`projects` maps a concrete directory path (no `*`, `?`, or `${project}`) to project-specific `filesystem`, `env` and `network` overrides. If multiple keys enclose the current project, only the deepest enclosing directory applies:

```jsonc
"projects": {
  "~/work": {
    "filesystem": { "~/work/shared": "read-only" }
  },
  "~/work/api": {
    "filesystem": { "${project}/.env": "read-write" },
    "env": ["STRIPE_*"]
  }
}
```

## Environment scrubbing (`env`)

Commands inherit your environment, except the variables `env` names. Each entry is a variable name or a pattern with `*`, matched against the whole name. The plugin strips matches from both OpenCode's hook environment and the wrapper script via `/usr/bin/env -u`:

```jsonc
"env": ["AWS_*", "*_TOKEN"]
```

The plugin drops nothing on its own. [Recommended configuration](recommended.md) lists the names worth dropping.

Variables dropped at startup (names only, never values) appear in `opencode-sandbox policy`. Variables that appear later in a shell call's environment are also scrubbed dynamically.

## Network isolation (`network`)

| Value | Behavior |
| --- | --- |
| `"allow"` (default) | Open network. Shell commands, `webfetch`, `websearch` and `execute` all reach everything. |
| `"deny"` | No network and no Unix sockets (such as `docker.sock`). `webfetch`, `websearch` and `execute` are refused. |
| `{ "allow": [...] }` | Closed, except what the list names. Shell commands reach it through a host-side filtering proxy, and `webfetch` is held to the same list. `websearch` and `execute` are refused. |

An allowlist keeps OS network isolation (`bwrap --unshare-net` on Linux, Seatbelt `(deny network*)` on macOS) and routes HTTP/HTTPS (`HTTP_PROXY`/`HTTPS_PROXY`) and arbitrary TCP (`ALL_PROXY=socks5h://`, plus `GIT_SSH_COMMAND` when any `:22` entry is listed) through a host-side HTTP/CONNECT + SOCKS5 proxy.

### Allowlist entries

Each entry is a host or a group, with an optional port:

| Entry | Opens |
| --- | --- |
| `proxy.golang.org`, `*.github.com` | That host, or any subdomain of that domain, on ports 80 and 443 |
| `registry.internal:8443`, `github.com:22` | That host on that port only |
| `@loopback` | `127.0.0.0/8`, `::1`, `localhost`, and `0.0.0.0/8`, on any port |
| `@private` | `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` and `fc00::/7`, on any port |
| `@link-local` | `169.254.0.0/16` and `fe80::/10`, on any port. This includes the cloud metadata address `169.254.169.254` |
| `@private:443` | A group, on that port only |

Nothing opens a group but listing it. A listed hostname that resolves into a group the list does not open is refused, which stops DNS rebinding: `db.internal` resolving to `10.0.0.5` needs `@private` as well. An unlisted name is never looked up. An IP address is reachable only through its group, and a public IP address is never reachable, so use a hostname.

### Shell commands, `webfetch`, `websearch` and `execute`

The tools that run inside OpenCode follow the same policy as shell commands:

```
network                  shell              webfetch                         websearch / execute
-----------------------  -----------------  -------------------------------  -------------------
"allow"                  anything           anything                         allowed
{ "allow": [...] }       listed only        listed only (each redirect too)  refused
"deny"                   nothing            refused                          refused
```

`websearch` and `execute` call out to services the plugin cannot name, so they run only while the network is open. OpenCode's permission rules apply as well: a call needs both to pass.

### How the proxy reaches the host

Under an allowlist on Linux, the host proxy listens on a `0600` Unix domain socket under `<dataDir>/sandbox/` bind-mounted into `bwrap --unshare-net`, and a small in-sandbox bridge forwards private `127.0.0.1` `HTTP_PROXY`/`HTTPS_PROXY` connections over that socket. On macOS, the proxy listens on an ephemeral `127.0.0.1` port and the Seatbelt profile allows outbound traffic to that exact port. Per-project overrides under `projects[dir].network` replace the global setting for that directory.

### `@loopback` on Linux

macOS lets a command reach this machine's own addresses directly where `@loopback` is listed. `bubblewrap` unshares the whole network namespace, so inside it `127.0.0.1` is the sandbox's own empty loopback and your host's services are out of reach. On Linux, `@loopback` therefore goes through the proxy and bridge:

- Programs that honor `HTTP_PROXY`, `HTTPS_PROXY` or `ALL_PROXY` (`curl`, `pip`, `npm`, `git` over HTTP, Python's `requests`) reach a service on the host's `localhost`.
- The bridge leaves `NO_PROXY` empty, because nothing may bypass the proxy to reach a loopback that is not there.
- Programs that open sockets themselves (`psql`, `redis-cli`, `nc`, a database driver, a test that dials a port) ignore proxy settings and cannot reach the host. Neither can Go programs, which never send `localhost` through a proxy. For those, use `"allow"` or run the service inside the project's own sandbox.

## File-tool guard and `grep` with `.env` files

Because OpenCode's built-in `grep` tool searches files directly inside the host process (outside `bwrap`/`sandbox-exec`), the file guard refuses `grep` on any directory that contains a denied file.

In practice, because `${project}/**/.env` is denied by default, **any project containing a `.env` file will cause bare `grep` calls (or `grep` on `.`) to be refused** with a message telling the agent to search via `shell` (for example `rg`, which runs inside the OS sandbox where `.env` is masked).

If you want fast searches in sandboxed repos that contain `.env`:

- Narrow `grep` calls to subdirectories without `.env` (for example `src/`), or
- Explicitly open `${project}/.env` in `filesystem` if it only holds non-sensitive local config.

## Linux vs. macOS differences

| Area | macOS (`sandbox-exec`) | Linux (`bubblewrap`) |
| --- | --- | --- |
| Pattern matching | Evaluated by the kernel via Seatbelt regexes | Pre-expanded against existing files when the wrapper builds |
| Nonexistent files matching patterns | Protected before creation | Cannot be masked before creation (a command can create a new `.env` or `opencode.json` where none existed) |
| `**` depth and cache | Kernel matches arbitrary depth; directory-rename holds walk up to depth 8 | Expands matches up to depth 8, cached for ~15s (deeper or newly created matches within that window are not masked) |
| Process isolation | Shares host process namespace | Private PID namespace (`--unshare-pid --proc /proc`) and `--die-with-parent` |
| `@loopback` in an allowlist | Direct | Through the proxy, for programs that honor proxy settings |

Wrapper scripts and Seatbelt profiles are cached in `<dataDir>/sandbox/` and pruned automatically after 30 days unused.

## Prerequisites and troubleshooting

### Linux: `bwrap: not found`

Install `bubblewrap`:

```sh
sudo apt install bubblewrap   # Debian / Ubuntu
sudo dnf install bubblewrap   # Fedora / RHEL
sudo pacman -S bubblewrap     # Arch
```

### Linux (Ubuntu 24.04+): user namespace permission denied

Ubuntu 24.04 restricts unprivileged user namespaces via AppArmor. Either install an AppArmor profile for `bwrap` or allow unprivileged user namespaces:

```sh
sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0
```

Inside Docker or Podman containers, ensure the container has permission to create user namespaces. You can verify `bwrap` directly with:

```sh
bwrap --dev-bind / / true
```

### macOS: nested sandbox error

macOS does not permit starting `sandbox-exec` inside an already-sandboxed process. Launch OpenCode outside the outer sandbox, or remove the plugin from the config of the session that runs inside it.

### Pattern covers too many directories

If a `filesystem` glob exceeds the walk limit (200,000 directories or 3 seconds), narrow its prefix so it starts inside a smaller subtree (for example under `${project}` rather than `/` or `${home}`).
