# Recommended configuration

The plugin ships only what a command needs to run: the project, scratch and cache directories, system paths, `$PATH` directories and git settings, with `.env` files denied. It leaves out everything that is a judgment about your machine. Add what fits your setup.

## Environment variables

Commands inherit your environment, so list the variables that hold credentials. This drops anything named like one, and the SSH and macOS keychain agents:

```jsonc
"env": [
  "*TOKEN*", "*SECRET*", "*PASSWORD*", "*PASSWD*", "*API_KEY*", "*APIKEY*",
  "*PRIVATE_KEY*", "*CREDENTIAL*", "AUTH_*", "*_AUTH", "*_AUTH_*",
  "SSH_AUTH_SOCK", "SECURITYSESSIONID"
]
```

The patterns avoid `*AUTH*` because it would also drop `GIT_AUTHOR_NAME` and `GIT_AUTHOR_EMAIL`. A name pattern cannot catch a key stored under a harmless name, so check `opencode-sandbox policy` for what is dropped.

## Toolchains

Home is closed, so a toolchain that keeps its files there needs a path.

Go:

```jsonc
"filesystem": { "~/go/pkg": "read-write" }
```

Rust:

```jsonc
"filesystem": {
  "~/.rustup": "read-only",
  "~/.cargo/bin": "read-only",
  "~/.cargo/config.toml": "read-only",
  "~/.cargo/registry": "read-write",
  "~/.cargo/git": "read-write",
  "~/.cargo/.package-cache": "read-write",
  "~/.cargo/.package-cache-mutate": "read-write",
  "~/.cargo/.global-cache": "read-write"
}
```

Node with nvm:

```jsonc
"filesystem": { "~/.nvm": "read-only" }
```

Python with uv:

```jsonc
"filesystem": { "${data}/uv": "read-only" }
```
