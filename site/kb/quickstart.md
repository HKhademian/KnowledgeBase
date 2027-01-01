<!-- kb: {"id":"kb-public/quickstart","title":"Quickstart","category":"guides","tags":["quickstart","install","cli"],"phrases":["install kb","mount static pack"],"updatedAt":"2027-01-01T00:00:00Z","status":"active","edges":[{"rel":"see_also","target":"kb://entry/kb-public/cli-reference"},{"rel":"see_also","target":"kb://entry/kb-public/mcp-guide"}]} -->
# Quickstart

KnowledgeBase requires Node.js `>= 20` and has zero npm runtime dependencies.

## 1. Check the CLI

Clone the repository (under an applicable written agreement; see `LICENSE`) and invoke `bin/kb.mjs` directly:

```sh
git clone https://github.com/HKhademian/knowledgebase.git
cd knowledgebase
node bin/kb.mjs --version
node bin/kb.mjs --help
```

Set `--home <dir>` or `KB_HOME` to isolate state outside `~/.kb`.

## 2. Mount This Public Static Pack

Because this website serves a real static KB pack at `./kb/`, you can mount it as a read-only `static-http` source using the two-step dry-run wall:

```sh
# Step 1: preview and obtain a single-use dryRunToken
kb source add kb-public \
  --backend static \
  --transport static-http \
  --uri https://hkhademian.github.io/knowledgebase/kb \
  --trust official \
  --mode ro \
  --dry-run

# Step 2: confirm with the printed token
kb source add kb-public \
  --backend static \
  --transport static-http \
  --uri https://hkhademian.github.io/knowledgebase/kb \
  --trust official \
  --mode ro \
  --dry-run-token <token>
```

For a local checkout of a pack directory, use `--transport static-fs --uri /path/to/pack`.

## 3. Search, Read, and Diagnose

```sh
kb catalog brief
kb entry search "zero-trust" --source kb-public
kb entry read kb-public/security-model --source kb-public
kb doctor
```

## 4. Bootstrap an MCP Host

Generate a host MCP configuration without hand-editing JSON or TOML:

```sh
kb bootstrap mcp --host vscode --config ./.vscode/mcp.json
```

See [MCP Server Guide](kb://entry/kb-public/mcp-guide) for read-only vs. opt-in write profiles, and [CLI Reference](kb://entry/kb-public/cli-reference) for the full command surface.
