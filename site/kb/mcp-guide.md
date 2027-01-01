<!-- kb: {"id":"kb-docs/mcp-guide","title":"MCP Server Guide","category":"guides","tags":["mcp","stdio","tools"],"phrases":["mcp server","read only profile","meta envelope"],"updatedAt":"2027-01-01T00:00:00Z","status":"active","edges":[{"rel":"see_also","target":"kb://entry/kb-docs/security-model"},{"rel":"see_also","target":"kb://entry/kb-docs/rom-contract"}],"evidenceTier":"verified-code","provenance":{"sourceRef":"src/mcp/stdio-server.mjs","observedAt":"2027-01-01T00:00:00Z","versionScope":"0.1.0","sourceTrust":"first-party"}} -->
# MCP Server Guide

`kb mcp` runs a local stdio Model Context Protocol server. JSON-RPC messages go to stdout, and diagnostics go to stderr.

```sh
kb mcp [--instance <name>] [--structured-json]
```

## Read-Only Default and Optional Write Tools

By default, `kb mcp` exposes 5 read-only tools:

1. `kb_sources_list` lists registered sources, packs, and endpoints.
2. `kb_search` searches entry metadata with paging, filters, and selected fields.
3. `kb_read` reads an entry body, outline, section, or line range wrapped as untrusted content.
4. `kb_context` fills a token budget from pack summaries and entry outlines.
5. `kb_source_doctor` checks connectivity and health for a source.

Write and sync tools stay hidden unless both of these environment variables are set:

- `KB_MCP_ENABLE_WRITES=1`
- `KB_MCP_WORKSPACE_ROOT=<existing non-symlink directory>`

When both are set, the server exposes all 14 tools, adding `kb_sync`, `kb_source_init`, `kb_source_add`, `kb_source_update`, `kb_source_remove`, `kb_source_pin`, `kb_source_toggle`, `kb_entry_save`, and `kb_entry_remove`. Every mutating tool requires a `confirm` value that matches the target ID, and remote changes also require the two-step `dryRun` and `dryRunToken` confirmation.

## Response Accounting (`_meta`)

Every response includes a `_meta` object with:

- `bytes`: The exact UTF-8 payload size.
- `approxTokens`: The estimated token count (`ceil(bytes / 4)`).
- `truncated` and `truncatedBy`: Whether output hit a limit or byte cap (`maxBytes` defaults to 8,192 bytes, with a maximum of 16,384 bytes).
- `totalMatches` and `nextCursor`: Included on paginated search and read responses.

## Host Configuration

Run `kb bootstrap mcp` to write host configuration files in `vscode`, `json-mcpServers`, or `toml` format:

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

Domain-specific tools are not added to `kb mcp`. They run in separate ROM servers, as described in [ROM Cartridge Contract](kb://entry/kb-docs/rom-contract).
