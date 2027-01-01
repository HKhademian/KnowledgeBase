<!-- kb: {"id":"kb-public/mcp-guide","title":"MCP Server Guide","category":"guides","tags":["mcp","stdio","tools"],"phrases":["mcp server","read only profile","meta envelope"],"updatedAt":"2027-01-01T00:00:00Z","status":"active","edges":[{"rel":"see_also","target":"kb://entry/kb-public/security-model"},{"rel":"see_also","target":"kb://entry/kb-public/rom-contract"}]} -->
# MCP Server Guide

`kb mcp` runs a local stdio Model Context Protocol server. JSON-RPC frames are written to stdout; diagnostics go strictly to stderr.

```sh
kb mcp [--instance <name>] [--structured-json]
```

## Read-Only Default vs. Opt-In Write Profile

By default, `kb mcp` exposes a **read-only profile of 5 tools**:

1. `kb_sources_list` - List registered sources, packs, and endpoints.
2. `kb_search` - Search entry metadata with paging, filters, and lean fields.
3. `kb_read` - Read an entry body, outline, section, or line range under an untrusted content envelope.
4. `kb_context` - Fill an explicit token budget from pack briefs and entry outlines.
5. `kb_source_doctor` - Inspect source connectivity and health.

Write and sync tools are hidden unless **both** environment gates are set:

- `KB_MCP_ENABLE_WRITES=1`
- `KB_MCP_WORKSPACE_ROOT=<existing non-symlink directory>`

When both are active, the full **14-tool surface** is exposed, adding `kb_sync`, `kb_source_init`, `kb_source_add`, `kb_source_update`, `kb_source_remove`, `kb_source_pin`, `kb_source_toggle`, `kb_entry_save`, and `kb_entry_remove`. Every mutating tool requires explicit `confirm` matching the target ID, and remote mutations additionally enforce the two-step `dryRun` / `dryRunToken` wall.

## Budget Envelope (`_meta`)

Every response carries a `_meta` accounting block reporting:

- `bytes`: Exact UTF-8 payload size.
- `approxTokens`: Estimated token count (`ceil(bytes / 4)`).
- `truncated` and `truncatedBy`: Whether output hit a limit or byte cap (`maxBytes` defaults to 8,192 B, max 16,384 B).
- `totalMatches` and `nextCursor`: Present for paginated search and read responses.

## Host Configuration

Use `kb bootstrap mcp` to emit host config files in `vscode`, `json-mcpServers`, or `toml` format:

```json
{
  "mcpServers": {
    "kb": {
      "command": "kb",
      "args": ["mcp"]
    }
  }
}
```

Domain-specific tools are never merged into `kb mcp`; they run in separate ROM servers described in [ROM Cartridge Contract](kb://entry/kb-public/rom-contract).
