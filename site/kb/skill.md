<!-- kb: {"id":"kb-public/skill","title":"Agent Setup Skill","category":"guides","tags":["agent","skill","setup","mcp"],"phrases":["agentic init","autonomous setup"],"updatedAt":"2027-01-01T00:00:00Z","status":"active","edges":[{"rel":"see_also","target":"kb://entry/kb-public/quickstart"},{"rel":"see_also","target":"kb://entry/kb-public/mcp-guide"},{"rel":"see_also","target":"kb://entry/kb-public/security-model"}]} -->
# Agent Setup Skill

This entry mirrors the canonical autonomous agent skill served at https://hkhademian.github.io/knowledgebase/SKILL.md.

## Prerequisites

- Node.js `>= 20` with zero external runtime dependencies.
- Supported on macOS, Linux, Windows, and WSL2.
- Keep pack files LF-only (`\n`) and avoid symlinks on Windows.
- Respect All Rights Reserved `LICENSE` and `TERMS_OF_USE.md` written agreement requirements.
- Never paste secrets, tokens, or credentials into chat; use OS keychain unlock (`kb daemon unlock <authRef> --stdin`) or local environment variables.

## Autonomous Setup Sequence

1. **Locate or clone the repository** and verify the CLI:

```sh
node bin/kb.mjs --version
```

2. **Mount this public pack** via the two-step dry-run wall (`--dry-run` then `--dry-run-token <token>`):

```sh
node bin/kb.mjs source add kb-public \
  --backend static --transport static-http \
  --uri https://hkhademian.github.io/knowledgebase/kb \
  --trust official --mode ro --dry-run
```

3. **Configure the MCP host** (`vscode`, `json-mcpServers`, or `toml`):

```sh
node bin/kb.mjs bootstrap mcp --host vscode --config ./.vscode/mcp.json
```

4. **Verify health** with the 12-point `kb doctor` suite:

```sh
node bin/kb.mjs doctor
```

## Read-Only Query Workflow

Under the default read-only MCP profile (`kb mcp`), follow progressive disclosure:

1. `kb_sources_list` - List mounted sources and trust tiers.
2. `kb_search` - Search compact JSONL indexes (metadata-only, no bodies).
3. `kb_read` - Read bounded entry sections, outlines, or byte ranges (`maxBytes` default 8,192 B, max 16,384 B).

See [Quickstart](kb://entry/kb-public/quickstart), [MCP Server Guide](kb://entry/kb-public/mcp-guide), and [Security Model](kb://entry/kb-public/security-model).
