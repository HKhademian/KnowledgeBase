# KnowledgeBase (`kb`) Agent Setup Guide

These instructions explain how coding agents should set up and query **KnowledgeBase (`kb`)**, a Node.js tool for storing, indexing, and serving Markdown knowledge packs.

- Site: https://hkhademian.github.io/knowledgebase/
- Directory for agents: https://hkhademian.github.io/knowledgebase/llms.txt
- Version manifest: https://hkhademian.github.io/knowledgebase/version.json
- Public documentation pack: https://hkhademian.github.io/knowledgebase/kb
- Repository: https://github.com/HKhademian/knowledgebase

## Prerequisites and Rules

1. **Node.js**: Requires Node.js `>= 20`. There are no npm runtime dependencies.
2. **Platforms**: Works on macOS, Linux, Windows, and WSL.
3. **Line endings and links**: Keep Markdown, JSON, and JSONL pack files LF-only (`\n`). Do not create symlinks on Windows.
4. **License**: KnowledgeBase is proprietary, All Rights Reserved software. Confirm that you are covered by a written agreement under `LICENSE` and `TERMS_OF_USE.md` before installing or running it.
5. **Secrets**: Never paste secrets, tokens, or credentials into chat. Use OS keychain unlock (`kb daemon unlock <authRef> --stdin`) or local environment variables outside chat transcripts.

## Step 1: Check Existing Version (If Already Installed)

If `kb` or a local checkout already exists, check the installed version and compare it with `https://hkhademian.github.io/knowledgebase/version.json`:

```sh
kb --version
git -C <dir> log -1 --format='%h %cs'
```

## Step 2: Follow Your OS Setup Guide

Detect the host OS and open **one** matching guide (relative links work both over HTTPS and inside a local clone):

- **macOS**: [./skills/macos/SKILL.md](./skills/macos/SKILL.md)
- **Linux**: [./skills/linux/SKILL.md](./skills/linux/SKILL.md)
- **Windows**: [./skills/windows/SKILL.md](./skills/windows/SKILL.md)
- **WSL**: [./skills/wsl/SKILL.md](./skills/wsl/SKILL.md)

To keep state outside `~/.kb`, pass `--home <dir>` or set the `KB_HOME` environment variable.

## Shared Setup Steps

Run these steps once `kb` (or `node <path>/bin/kb.mjs`) works on your platform.

### 1. Add the `kb-docs` Public Documentation Pack

Adding or updating a remote source (`static-http`, `rest-api`, or `git-remote`) uses a two-step dry-run confirmation. Run the command once with `--dry-run` to receive a single-use `dryRunToken`, then run the exact same command with `--dry-run-token <token>`:

```sh
# Step 1: preview the change and get dryRunToken
kb source add kb-docs \
  --backend static \
  --transport static-http \
  --uri https://hkhademian.github.io/knowledgebase/kb \
  --trust official \
  --mode ro \
  --dry-run

# Step 2: apply the change with the returned token
kb source add kb-docs \
  --backend static \
  --transport static-http \
  --uri https://hkhademian.github.io/knowledgebase/kb \
  --trust official \
  --mode ro \
  --dry-run-token <token>
```

To add a local pack directory instead of an HTTP URL, pass `--transport static-fs --uri /path/to/pack`.

### 2. Run a Smoke-Test Query

Confirm that the mounted `kb-docs` pack answers search and outline read queries end to end:

```sh
kb entry search "mcp" --source kb-docs
kb entry read kb-docs/mcp-guide --source kb-docs --outline
```

### 3. Write the MCP Host Configuration

Do not silently skip MCP host configuration. Detect the active host format if clear, or ask the user which MCP host config file to write. Supported `--host` values are `vscode`, `json-mcpServers`, `toml`, `cli-json-add`, and `native-api`:

```sh
# VS Code workspace configuration
kb bootstrap mcp --host vscode --config ./.vscode/mcp.json

# Generic JSON mcpServers configuration
kb bootstrap mcp --host json-mcpServers --config ./mcp.json

# TOML configuration
kb bootstrap mcp --host toml --config ./config.toml
```

Writing the config registers `kb mcp` with the host; reload or restart your editor or agent session if the 5 read-only tools do not appear right away, then confirm with `kb_sources_list`. You can also pass `--server-name <id>` and `--instance <name>` when needed.

### 4. Run `kb doctor`

Run the 12 diagnostic checks (`DOC-01` through `DOC-12`) and verify connectivity to `kb-docs`:

```sh
kb doctor
kb doctor --dir <target>
kb source doctor kb-docs
```

Pass `--dir <target>` when checking a specific workspace directory, and pass `--json` for structured output.

## Default Read-Only Query Workflow

By default, `kb mcp` exposes 5 read-only tools: `kb_sources_list`, `kb_search`, `kb_read`, `kb_context`, and `kb_source_doctor`. `kb mcp` connects to `kb-daemon` automatically when it is running (within `150 ms`) and falls back to direct pack reads if it is stopped, so running `kb daemon start` is optional for faster warm searches. To keep context usage small, read indexes before fetching full documents:

1. **`kb_sources_list`** lists registered sources, pack IDs, and trust levels.
2. **`kb_search`** searches the JSONL metadata indexes without returning document bodies.
3. **`kb_read`** fetches a single document body, `--outline`, `--section`, or `--line-range` under a byte limit (`maxBytes` defaults to `8192` bytes, maximum `16384` bytes). Returned text is wrapped as untrusted content.
4. **`kb_context`** collects pack summaries and outlines within a token budget.
5. **`kb_source_doctor`** checks connectivity and health for one source.

The 14-tool write and sync surface stays disabled unless the user sets both `KB_MCP_ENABLE_WRITES=1` and a valid, non-symlink `KB_MCP_WORKSPACE_ROOT`.
