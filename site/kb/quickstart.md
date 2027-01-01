<!-- kb: {"id":"kb-docs/quickstart","title":"Quickstart","category":"guides","tags":["quickstart","install","cli"],"phrases":["install kb","mount static pack"],"updatedAt":"2027-01-01T00:00:00Z","status":"active","edges":[{"rel":"see_also","target":"kb://entry/kb-docs/cli-reference"},{"rel":"see_also","target":"kb://entry/kb-docs/mcp-guide"}],"evidenceTier":"verified-code","provenance":{"sourceRef":"bin/kb.mjs","observedAt":"2027-01-01T00:00:00Z","versionScope":"0.1.0","sourceTrust":"first-party"}} -->
# Quickstart

KnowledgeBase requires Node.js `>= 20` and has no runtime npm dependencies.

## 1. Check the CLI

Clone the repository under a written agreement (see `LICENSE`) and run `bin/kb.mjs` directly:

```sh
git clone https://github.com/HKhademian/knowledgebase.git
cd knowledgebase
node bin/kb.mjs --version
node bin/kb.mjs --help
```

To store state somewhere other than `~/.kb`, pass `--home <dir>` or set `KB_HOME`.

## 2. Add the Public Documentation Pack

This website serves its documentation as a KnowledgeBase pack at `./kb/`. Adding a remote source requires a two-step dry-run confirmation: run the command with `--dry-run` to get a single-use token, then run it again with `--dry-run-token <token>`.

```sh
# Step 1: preview the change and get a single-use dryRunToken
kb source add kb-docs \
  --backend static \
  --transport static-http \
  --uri https://hkhademian.github.io/knowledgebase/kb \
  --trust official \
  --mode ro \
  --dry-run

# Step 2: confirm with the printed token
kb source add kb-docs \
  --backend static \
  --transport static-http \
  --uri https://hkhademian.github.io/knowledgebase/kb \
  --trust official \
  --mode ro \
  --dry-run-token <token>
```

To add a local pack directory instead of an HTTP URL, use `--transport static-fs --uri /path/to/pack`.

## 3. Search, Read, and Run Diagnostics

```sh
kb catalog brief
kb entry search "security" --source kb-docs
kb entry read kb-docs/security-model --source kb-docs
kb doctor
```

## 4. Configure an MCP Host

Generate an MCP host config file without editing JSON or TOML by hand:

```sh
kb bootstrap mcp --host vscode --config ./.vscode/mcp.json
```

See [MCP Server Guide](kb://entry/kb-docs/mcp-guide) for read-only and write profiles, and [CLI Reference](kb://entry/kb-docs/cli-reference) for the full list of commands.
