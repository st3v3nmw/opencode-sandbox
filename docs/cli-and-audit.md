# CLI and Audit Log

Install the CLI globally with `bun add -g @st3v3nmw/opencode-sandbox`, or run it via `bunx @st3v3nmw/opencode-sandbox <command>`. From a local checkout you can also use `bun run stats` and `bun run policy`.

Global flags:

- `opencode-sandbox --help` (`-h`)
- `opencode-sandbox --version` (`-v`)

All commands accept `--name value` and `--name=value`, and reject unknown options or missing values so typos cannot silently change reports.

## `stats`

Summarizes what the sandbox allowed and refused, by action and by calendar month. Entries that earlier versions wrote for the permission judge and for your config's rules are ignored.

```sh
opencode-sandbox stats [options]
```

| Option | Default | Description |
| --- | --- | --- |
| `--since` | `180d` | Window start: duration (`30d`, `4w`, `12h`, `90m`) or date (`2026-11-01`). |
| `--until` | now | Window end, same formats. A date-only value (`2026-11-01`) includes the entire UTC day. |
| `--project` | all | Filter to entries whose `directory` contains `TEXT`. |
| `--top` | off | Also list the most frequent refusals. |
| `--limit` | `8` (`10` for `--top`) | Show the N busiest actions and `--top` items (`0` shows all). |
| `--data-dir` | `~/.local/state/opencode-sandbox` | Override the data directory. |

### Reading the output

- **Action table**: one row per action (`read`, `edit`, `webfetch`, `execute`, `network` for connections through the proxy, and so on) with its request count and the share `ALLOWED` and `DENIED`. Only file tool calls the guard refused, `webfetch` calls it refused, and proxy connections are logged, so a row's `REQUESTS` is not how often the agent used that tool.
- **Monthly table**: request count and denied share per UTC month.

Examples:

```sh
opencode-sandbox stats --since 30d
opencode-sandbox stats --since 2026-11-01 --until 2026-11-30 --project my-api
opencode-sandbox stats --since 14d --top --limit 15
```

## `policy`

Displays the effective sandbox policy snapshot recorded the last time OpenCode started in each project with `enabled: true`.

```sh
opencode-sandbox policy [options]
```

| Option | Default | Description |
| --- | --- | --- |
| `--project` | all | Only show projects whose directory contains `TEXT`. |
| `--data-dir` | `~/.local/state/opencode-sandbox` | Override the data directory. |

Each project section displays:

- Sandbox status (`running` or `not running (<reason>)`) and UTC timestamp of the last start.
- Effective filesystem entries ordered from least specific to most specific (`PATH`, `LEVEL`, `SOURCE`).
- Any detected gaps (for example a macOS pattern too large to list for rename protection).
- Network mode (`allow`, `deny`, or `loopback`).
- Dropped environment variable names and why each was scrubbed (`default`, `name`, `value`, `config`).

When you disable the sandbox for a project (`enabled: false`) and start OpenCode there, its stale snapshot is removed automatically.

## Audit log format and retention

Logs are stored under `<dataDir>` (default `~/.local/state/opencode-sandbox`) with `0700` directory and `0600` file permissions:

- Monthly files: `audit-YYYY-MM.jsonl` (UTC month).
- Symlink: `audit.jsonl` pointing to the latest monthly file.
- Retention: on plugin startup, files whose month ended more than 6 months ago are pruned automatically.

### Sanitization

Before writing an entry:

- Paths matching your home directory are shortened to `~`.
- `webfetch` URLs drop fragments and passwords, replace any username with `redacted`, and collapse query strings to a bare `?`.
- Individual resource strings and `why` reasons are truncated at 500 characters.

### Entry schema

Each line is a JSON object with these fields:

| Field | Type | Notes |
| --- | --- | --- |
| `time` | `number` | Unix timestamp in milliseconds |
| `sessionID` | `string` | OpenCode session ID (empty for proxy connections, which the proxy cannot attribute) |
| `directory` | `string` | Project directory (home shortened to `~`) |
| `action` | `string` | `read`, `glob`, `grep`, `write`, `edit`, `patch`, `webfetch`, `execute`, or `network` |
| `resources` | `string[]` | The path or URL that was refused, or `host:port` for a connection |
| `effect` | `"allow"` \| `"deny"` | Whether the sandbox let it through |
| `by` | `"sandbox"` | Always `sandbox`. Lines with any other value come from older versions and are ignored |
| `why` | `string?` | Why a connection was refused |
