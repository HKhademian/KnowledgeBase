<!-- kb: {"id":"kb-docs/cli-reference","title":"CLI Reference","category":"reference","tags":["cli","commands","reference"],"phrases":["kb commands","cli flags"],"updatedAt":"2027-01-01T00:00:00Z","status":"active","edges":[{"rel":"see_also","target":"kb://entry/kb-docs/quickstart"},{"rel":"see_also","target":"kb://entry/kb-docs/security-model"}],"evidenceTier":"verified-code","provenance":{"sourceRef":"src/cli/main.mjs","observedAt":"2027-01-01T00:00:00Z","versionScope":"0.1.0","sourceTrust":"first-party"}} -->
# CLI Reference

Usage:

```sh
kb [global options] <command> [arguments]
```

## Global Options

- `--home <dir>`: Override the KB home directory (precedence is `--home`, then `KB_HOME`, then `~/.kb`).
- `--instance <name>`: Select a named `kb-daemon` instance (default: `default`).
- `--tmp-root <dir>`: Use a separate root directory for runtime sockets.
- `--json`: Write machine-readable JSON with `_meta` size accounting to stdout.
- `--quiet`: Suppress human-readable output.
- `--help`, `-h`, `--version`: Print usage information or the version number.

## Catalog and Pack Commands

- `kb catalog list [--pack <dir> | --source <id>] [--limit <n>]`
- `kb catalog brief [--pack <dir> | --source <id>] [--json]`
- `kb catalog facets --pack <id> [--json]`
- `kb catalog init|add-edge|remove-edge|validate|diff|stats|tree <dir>`
- `kb catalog context --budget <tokens> [--source <id>] [--json]`
- `kb pack lint [--dir <pack> | --source <id>] [--strict] [--public-only]`
- `kb index rebuild [--dir <pack> | --source <id>] [--json]`

## Source and Entry Commands

- `kb source list`
- `kb source init <id> --dir <dir> [--pack-id <id>] [--title <title>]`
- `kb source add <id> --backend <static|dynamic|git> --transport <t> --uri <uri> --trust <trust> --mode <ro|rw>`
- `kb source update|doctor|remove|pin|toggle <id> ...`
- `kb entry search <query> [--source <id>] [--category <c>] [--tag <t>] [--phrase <p>] [--limit <n>] [--cursor <c>]`
- `kb entry read <entryId> --source <id> [--raw] [--outline] [--section <slug>] [--line-range <a:b>] [--max-bytes <n>]`
- `kb entry save --source <id> --entry-id <id> --title <t> --category <c> (--file <path> | --body <text>) [--if-sha256 <hex> | --if-absent]`
- `kb entry remove <entryId> --source <id> [--reason <r>] [--replaced-by <id>]`
- `kb sync [--source <id>]` and `kb cache prune [--dry-run]`

## Daemon, Instance, ROM, and MCP Commands

- `kb bootstrap [mcp] [--pointer <pack-or-url>] [--host <format>] [--config <path>] [--ca <path>]`
- `kb doctor [--dir <dir>] [--fix] [--instance <name> | --all]`
- `kb update status | update --check | update --apply --manifest <p> --signature <p> --bundle <p>`
- `kb instance bind <name> [--dir <path>] [--idle-timeout <dur>] | unbind | bindings`
- `kb daemon list | prune | start | status | stop | unlock <authRef> | lock`
- `kb rom list | rom validate <dir> | rom run <romId> [-- <args...>]`
- `kb mcp [--instance <name>] [--structured-json]`

Remote changes (`static-http`, `rest-api`, and `git-remote`) require a two-step dry-run confirmation (`--dry-run`, then `--dry-run-token <token>`). See [Security Model](kb://entry/kb-docs/security-model).
