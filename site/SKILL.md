# KnowledgeBase (`kb`) Autonomous Agent Setup Skill

Canonical setup and usage instructions for autonomous coding agents configuring **KnowledgeBase (`kb`)**, a pure-Node.js zero-dependency knowledge microkernel.

- Site: https://hkhademian.github.io/knowledgebase/
- Machine directory: https://hkhademian.github.io/knowledgebase/llms.txt
- Public static pack: https://hkhademian.github.io/knowledgebase/kb
- Repository: https://github.com/HKhademian/knowledgebase

## Prerequisites & Rules

1. **Runtime**: Node.js `>= 20` (zero npm runtime dependencies).
2. **Platforms**: Supported on macOS, Linux, Windows, and WSL2.
3. **Line endings & filesystem**: Keep pack Markdown and JSONL files LF-only (`\n`); do not create symlinks on Windows.
4. **Licensing**: KnowledgeBase is proprietary, All Rights Reserved software. Verify you operate under an applicable written agreement per `LICENSE` and `TERMS_OF_USE.md` before installing or executing.
5. **Secrets hygiene**: **Never paste secrets, tokens, or credentials into chat.** Use OS keychain integration (`kb daemon unlock <authRef> --stdin`) or local environment variables outside chat transcripts.

## Autonomous Setup Sequence

Run the following steps in order. Prefer `node bin/kb.mjs` directly from the checkout (or `npm link` if a global `kb` shim is explicitly desired).

### 1. Locate or Clone Repository

If the repository is not already present locally:

```sh
git clone https://github.com/HKhademian/knowledgebase.git
cd knowledgebase
```

### 2. Verify the CLI

```sh
node bin/kb.mjs --version
node bin/kb.mjs --help
```

Optional isolation: pass `--home <dir>` or set `KB_HOME` to keep state outside `~/.kb`.

### 3. Mount the Public Static Pack

Remote mutations (`static-http`, `rest-api`, `git-remote`) are guarded by a two-step dry-run wall. Run once with `--dry-run` to obtain a single-use `dryRunToken`, then re-run the identical command with `--dry-run-token <token>`:

```sh
# Step 1: preview and obtain dryRunToken
node bin/kb.mjs source add kb-public \
  --backend static \
  --transport static-http \
  --uri https://hkhademian.github.io/knowledgebase/kb \
  --trust official \
  --mode ro \
  --dry-run

# Step 2: apply using the returned single-use token
node bin/kb.mjs source add kb-public \
  --backend static \
  --transport static-http \
  --uri https://hkhademian.github.io/knowledgebase/kb \
  --trust official \
  --mode ro \
  --dry-run-token <token>
```

For a local pack directory instead of HTTP, use `--transport static-fs --uri /path/to/pack`.

### 4. Configure the MCP Host

Generate a host MCP configuration without hand-editing JSON or TOML. Supported `--host` formats are `vscode`, `json-mcpServers`, `toml`, `cli-json-add`, and `native-api`:

```sh
# Example: VS Code workspace config
node bin/kb.mjs bootstrap mcp --host vscode --config ./.vscode/mcp.json

# Example: generic JSON mcpServers config
node bin/kb.mjs bootstrap mcp --host json-mcpServers --config ./mcp.json

# Example: TOML host config
node bin/kb.mjs bootstrap mcp --host toml --config ./config.toml
```

Optional flags: `--server-name <id>` and `--instance <name>`.

### 5. Verify with `kb doctor`

Run the 12-point health check (`DOC-01` through `DOC-12`):

```sh
node bin/kb.mjs doctor
```

Use `--json` for structured output or `--dir <dir>` to target a specific workspace.

## Default Read-Only Query Workflow

`kb mcp` starts in a **read-only default profile (5 tools)**: `kb_sources_list`, `kb_search`, `kb_read`, `kb_context`, and `kb_source_doctor`. Follow progressive disclosure to keep token usage bounded:

1. **`kb_sources_list`** - Inspect registered sources, pack IDs, and trust tiers.
2. **`kb_search`** - Search compact JSONL indexes (metadata-only; never returns entry bodies). Narrow with `source`, `category`, `tags`, `limit`, `fields`, and `cursor`.
3. **`kb_read`** - Fetch a specific entry body, `--outline`, `--section`, or `--line-range` under an explicit `maxBytes` cap (default `8192` B, max `16384` B) and untrusted content envelope.

Additional read-only helpers:
- **`kb_context`** - Fill an explicit token budget from pack briefs and outlines.
- **`kb_source_doctor`** - Check connectivity and health for a specific source.

CLI equivalents:

```sh
node bin/kb.mjs source list
node bin/kb.mjs catalog brief
node bin/kb.mjs entry search "mcp" --source kb-public
node bin/kb.mjs entry read kb-public/mcp-guide --source kb-public --outline
```

Write and sync tools (`14`-tool surface) remain hidden unless **both** `KB_MCP_ENABLE_WRITES=1` and a valid non-symlink `KB_MCP_WORKSPACE_ROOT` are explicitly set by the user.
