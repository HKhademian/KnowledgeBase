<!-- kb: {"id":"kb-docs/skill","title":"Agent Setup Skill","category":"guides","tags":["agent","skill","setup","mcp"],"phrases":["agent setup","setup guide"],"updatedAt":"2027-01-01T00:00:00Z","status":"active","edges":[{"rel":"see_also","target":"kb://entry/kb-docs/quickstart"},{"rel":"see_also","target":"kb://entry/kb-docs/mcp-guide"},{"rel":"see_also","target":"kb://entry/kb-docs/security-model"}]} -->
# Agent Setup Skill

This document matches the setup guide served at https://hkhademian.github.io/knowledgebase/SKILL.md.

## Prerequisites

- Node.js `>= 20`, with no runtime npm dependencies.
- Supported on macOS, Linux, Windows, and WSL.
- Keep Markdown, JSON, and JSONL pack files LF-only (`\n`) and do not create symlinks on Windows.
- KnowledgeBase is proprietary, All Rights Reserved software. Make sure a written agreement covers your use under `LICENSE` and `TERMS_OF_USE.md`.
- Never paste secrets, tokens, or credentials into chat. Use OS keychain unlock (`kb daemon unlock <authRef> --stdin`) or local environment variables instead.

## Setup Steps

1. Locate or clone the repository (prefer a shared path such as `~/.local/share/knowledgebase`, or ask the user before cloning inside an unrelated project repo), then verify that Node.js runs the CLI:

```sh
node bin/kb.mjs --version
```

- On macOS, Linux, and WSL, offer or run `npm link` when npm's global prefix is writable to add a global `kb` command, then verify with `kb --version`.
- On Windows, or if `npm link` hits permission errors, do not force symlinks; keep using `node ~/.local/share/knowledgebase/bin/kb.mjs` and pass that full command in `kb bootstrap mcp` or your host MCP config.

2. Add the `kb-docs` public documentation pack using the two-step dry-run confirmation (`--dry-run`, then `--dry-run-token <token>`):

```sh
node bin/kb.mjs source add kb-docs \
  --backend static --transport static-http \
  --uri https://hkhademian.github.io/knowledgebase/kb \
  --trust official --mode ro --dry-run
```

3. Run a smoke-test query to confirm the pack answers searches and outline reads:

```sh
node bin/kb.mjs entry search "mcp" --source kb-docs
node bin/kb.mjs entry read kb-docs/mcp-guide --source kb-docs --outline
```

4. Ask the user which MCP host configuration to write (or detect the active host format) instead of skipping it (`vscode`, `json-mcpServers`, or `toml`):

```sh
node bin/kb.mjs bootstrap mcp --host vscode --config ./.vscode/mcp.json
```

Writing the config registers `kb mcp` with the host; reload or restart your editor or agent session if the 5 read-only tools do not appear right away, then confirm with `kb_sources_list`.

5. Run the 12 diagnostic checks in `kb doctor` (pass `--dir <target>` for a specific workspace) and check the `kb-docs` source:

```sh
node bin/kb.mjs doctor
node bin/kb.mjs source doctor kb-docs
```

## Read-Only Query Workflow

Under the default read-only MCP profile (`kb mcp`), read indexes before fetching full documents. `kb mcp` connects to `kb-daemon` automatically when it is running (within `150 ms`) and falls back to direct pack reads if it is stopped, so running `kb daemon start` is optional for faster warm searches:

1. `kb_sources_list` lists registered sources and their trust levels.
2. `kb_search` searches the JSONL metadata indexes without returning document bodies.
3. `kb_read` reads an entry outline, section, or byte range (`maxBytes` defaults to 8,192 bytes, with a maximum of 16,384 bytes).

See [Quickstart](kb://entry/kb-docs/quickstart), [MCP Server Guide](kb://entry/kb-docs/mcp-guide), and [Security Model](kb://entry/kb-docs/security-model).
