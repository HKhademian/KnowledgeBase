<!-- kb: {"id":"kb-docs/skill","title":"Agent Setup Skill","category":"guides","tags":["agent","skill","setup","mcp"],"phrases":["agent setup","setup guide"],"updatedAt":"2027-01-01T00:00:00Z","status":"active","edges":[{"rel":"see_also","target":"kb://entry/kb-docs/quickstart"},{"rel":"see_also","target":"kb://entry/kb-docs/mcp-guide"},{"rel":"see_also","target":"kb://entry/kb-docs/security-model"}],"evidenceTier":"verified-code","provenance":{"sourceRef":"site/SKILL.md","observedAt":"2027-01-01T00:00:00Z","versionScope":"0.1.0","sourceTrust":"first-party"}} -->
# Agent Setup Skill

This document matches the setup guide served at https://hkhademian.github.io/knowledgebase/SKILL.md.

## Prerequisites

- Node.js `>= 20`, with no runtime npm dependencies.
- Supported on macOS, Linux, Windows, and WSL.
- Keep Markdown, JSON, and JSONL pack files LF-only (`\n`) and do not create symlinks on Windows.
- KnowledgeBase is proprietary, All Rights Reserved software. Make sure a written agreement covers your use under `LICENSE` and `TERMS_OF_USE.md`.
- Never paste secrets, tokens, or credentials into chat. Use OS keychain unlock (`kb daemon unlock <authRef> --stdin`) or local environment variables instead.

## Step 1: Check Existing Version

If `kb` or a local checkout already exists, run `kb --version` (or `git -C <dir> log -1 --format='%h %cs'`) and compare with https://hkhademian.github.io/knowledgebase/version.json.

## Step 2: Follow Your OS Setup Guide

Detect the host OS and open one matching guide:

- macOS: https://hkhademian.github.io/knowledgebase/skills/macos/SKILL.md
- Linux: https://hkhademian.github.io/knowledgebase/skills/linux/SKILL.md
- Windows: https://hkhademian.github.io/knowledgebase/skills/windows/SKILL.md
- WSL: https://hkhademian.github.io/knowledgebase/skills/wsl/SKILL.md

## Shared Setup Steps

1. Add the `kb-docs` public documentation pack using the two-step dry-run confirmation (`--dry-run`, then `--dry-run-token <token>`):

```sh
kb source add kb-docs \
  --backend static --transport static-http \
  --uri https://hkhademian.github.io/knowledgebase/kb \
  --trust official --mode ro --dry-run
```

2. Run a smoke-test query to confirm the pack answers searches and outline reads:

```sh
kb entry search "mcp" --source kb-docs
kb entry read kb-docs/mcp-guide --source kb-docs --outline
```

3. Ask the user which MCP host configuration to write (or detect the active host format) instead of skipping it (`vscode`, `json-mcpServers`, or `toml`):

```sh
kb bootstrap mcp --host vscode --config ./.vscode/mcp.json
```

Writing the config registers `kb mcp` with the host; reload or restart your editor or agent session if the 5 read-only tools do not appear right away, then confirm with `kb_sources_list`.

4. Run the 12 diagnostic checks in `kb doctor` (pass `--dir <target>` for a specific workspace) and check the `kb-docs` source:

```sh
kb doctor
kb doctor --dir <target>
kb source doctor kb-docs
```

## Read-Only Query Workflow

Under the default read-only MCP profile (`kb mcp`), read indexes before fetching full documents. `kb mcp` connects to `kb-daemon` automatically when it is running (within `150 ms`) and falls back to direct pack reads if it is stopped, so running `kb daemon start` is optional for faster warm searches:

1. `kb_sources_list` lists registered sources and their trust levels.
2. `kb_search` searches the JSONL metadata indexes without returning document bodies.
3. `kb_read` reads an entry outline, section, or byte range (`maxBytes` defaults to 8,192 bytes, maximum 16,384 bytes).
4. `kb_context` collects pack summaries and outlines within a token budget.
5. `kb_source_doctor` checks connectivity and health for one source.

See [Quickstart](kb://entry/kb-docs/quickstart), [MCP Server Guide](kb://entry/kb-docs/mcp-guide), and [Security Model](kb://entry/kb-docs/security-model).
