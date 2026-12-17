# Changelog

All notable changes are listed here, newest first. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

## [0.2.0] - 2026-12-17

### Removed

- **Breaking:** the `enabled` option. The sandbox is on whenever the plugin is loaded, so a config that set `"enabled": false` now gets a sandbox. To turn it off, remove the plugin from your OpenCode config. A leftover `enabled` is warned about and ignored.
- **Breaking:** the audit log, the `auditLog` option, and the `opencode-sandbox stats` command. Refusals still reach the agent as before, but the plugin no longer records them. Existing `audit-*.jsonl` files under `dataDir` are left alone and can be deleted.
- **Breaking:** the credential defaults. Variables named like a credential, values shaped like a key, and `SSH_AUTH_SOCK` and `SECURITYSESSIONID` are no longer dropped, so `env` drops only what it names. The plugin keeps no opinion about your credentials, and [Recommended configuration](docs/recommended.md) lists names to start from.
- **Breaking:** the `!NAME` entries of `env`, which existed to keep what the defaults dropped.
- **Breaking:** the toolchain paths `~/.cargo`, `~/.rustup`, `~/.nvm`, `~/go/pkg` and `${data}/uv`, which are no longer open by default. Add them from the same page.

### Added

- Allowlist groups `@loopback`, `@private` and `@link-local`, with an optional port as in `@private:443`. They open this machine's own addresses, the private ranges, and the link-local ranges, which include the cloud metadata address, and nothing opens them but listing them.

### Changed

- Unknown option keys are warned about and ignored instead of refusing to start, so a config written for another version of the plugin still loads. The warning names the keys the plugin has, and what replaced a key from an earlier version.
- **Breaking:** `network: "loopback"` is gone. Write `{ "allow": ["@loopback"] }`, which can also list hosts.
- **Breaking:** `webfetch` and `websearch` follow `network`. An open network lets them through unchecked. An allowlist holds `webfetch` to its entries, each redirect included, and refuses `websearch` and `execute`. `deny` refuses all three. Before, `webfetch` was always screened for private addresses and left to OpenCode's permission rules.
- **Breaking:** an IP address is reachable only through a group, and a listed hostname that resolves into a group the allowlist does not open is refused.

## [0.1.0] - 2026-12-16

First release. An OS sandbox for OpenCode, so an agent keeps working while you are away. It continues [opencode-unattended](https://github.com/st3v3nmw/opencode-unattended) after that project dropped its permission judge. Allow what the agent may do in your permission rules, deny what must never run, and let the sandbox be the boundary.

### Added

- A sandbox, off unless `enabled` is set. Shell commands run inside `sandbox-exec` (macOS) or `bubblewrap` (Linux), and the file tools refuse the same paths. It doesn't change what is allowed, only what an allowed request can reach. Everything is denied except what programs need to run. Writes go to the project, scratch and cache directories and the repository's git directories, with hooks and config read-only. Your home directory, `.env` files and OpenCode's data are denied. `filesystem` sets `deny`, `read-only` or `read-write` per path, and `projects` overrides it per directory. If the sandbox can't start, every shell command and file tool call is refused and the agent is told to stop and report why.
- Commands in the sandbox don't inherit credentials from your environment: variables named like one, values shaped like one, and `SSH_AUTH_SOCK` are dropped. `env` adds names or keeps one with `!NAME`, and `projects` entries take `env`, so one repository can keep a credential the rest of your projects drop.
- `network` is `allow`, `deny`, `loopback`, or a mapping with an `allow` list of hosts that a host-side HTTP/CONNECT proxy serves. `loopback` reaches only this machine's own addresses on macOS and Linux, and programs that honor `HTTP_PROXY`, `HTTPS_PROXY` or `ALL_PROXY` reach a service on the host. `deny` also cuts off unix sockets such as `docker.sock`.
- `webfetch` is always screened, whatever `network` is, for loopback, private, link-local and cloud-metadata addresses, as literals, by DNS, and across redirects. `execute`, which fetches from the host, is disabled unless `network` is `allow`.
- A monthly audit log of what the sandbox refused and every connection through its proxy, and `opencode-sandbox stats`, which reports `ALLOWED` and `DENIED` per action and per month.
- `opencode-sandbox policy`, which prints what the sandbox protects in each project, where each entry came from, and whether it is running there.

[Unreleased]: https://github.com/st3v3nmw/opencode-sandbox/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/st3v3nmw/opencode-sandbox/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/st3v3nmw/opencode-sandbox/releases/tag/v0.1.0
