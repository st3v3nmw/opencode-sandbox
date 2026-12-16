# Changelog

All notable changes are listed here, newest first. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [0.1.0] - 2026-12-16

First release. An OS sandbox for OpenCode, so an agent keeps working while you are away. It continues [opencode-unattended](https://github.com/st3v3nmw/opencode-unattended) after that project dropped its permission judge. Allow what the agent may do in your permission rules, deny what must never run, and let the sandbox be the boundary.

### Added

- A sandbox, off unless `enabled` is set. Shell commands run inside `sandbox-exec` (macOS) or `bubblewrap` (Linux), and the file tools refuse the same paths. It doesn't change what is allowed, only what an allowed request can reach. Everything is denied except what programs need to run. Writes go to the project, scratch and cache directories and the repository's git directories, with hooks and config read-only. Your home directory, `.env` files and OpenCode's data are denied. `filesystem` sets `deny`, `read-only` or `read-write` per path, and `projects` overrides it per directory. If the sandbox can't start, every shell command and file tool call is refused and the agent is told to stop and report why.
- Commands in the sandbox don't inherit credentials from your environment: variables named like one, values shaped like one, and `SSH_AUTH_SOCK` are dropped. `env` adds names or keeps one with `!NAME`, and `projects` entries take `env`, so one repository can keep a credential the rest of your projects drop.
- `network` is `allow`, `deny`, `loopback`, or a mapping with an `allow` list of hosts that a host-side HTTP/CONNECT proxy serves. `loopback` reaches only this machine's own addresses on macOS and Linux, and programs that honor `HTTP_PROXY`, `HTTPS_PROXY` or `ALL_PROXY` reach a service on the host. `deny` also cuts off unix sockets such as `docker.sock`.
- `webfetch` is always screened, whatever `network` is, for loopback, private, link-local and cloud-metadata addresses, as literals, by DNS, and across redirects. `execute`, which fetches from the host, is disabled unless `network` is `allow`.
- A monthly audit log of what the sandbox refused and every connection through its proxy, and `opencode-sandbox stats`, which reports `ALLOWED` and `DENIED` per action and per month.
- `opencode-sandbox policy`, which prints what the sandbox protects in each project, where each entry came from, and whether it is running there.

[0.1.0]: https://github.com/st3v3nmw/opencode-sandbox/releases/tag/v0.1.0
