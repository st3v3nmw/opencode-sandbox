# CLI

Install the CLI globally with `bun add -g @st3v3nmw/opencode-sandbox`, or run it via `bunx @st3v3nmw/opencode-sandbox <command>`. From a local checkout you can also use `bun run policy`.

Global flags:

- `opencode-sandbox --help` (`-h`)
- `opencode-sandbox --version` (`-v`)

All commands accept `--name value` and `--name=value`, and reject unknown options or missing values.

## `policy`

Displays the effective sandbox policy snapshot recorded the last time OpenCode started in each project.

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
- Network mode (`allow`, `deny`, or an allowlist).
- Dropped environment variable names and why each was scrubbed (`default`, `name`, `value`, `config`).
