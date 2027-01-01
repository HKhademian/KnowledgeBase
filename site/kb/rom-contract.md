<!-- kb: {"id":"kb-docs/rom-contract","title":"ROM Cartridge Contract","category":"architecture","tags":["rom","extensibility","plugins"],"phrases":["rom json","extension package"],"updatedAt":"2027-01-01T00:00:00Z","status":"active","edges":[{"rel":"see_also","target":"kb://entry/kb-docs/mcp-guide"},{"rel":"see_also","target":"kb://entry/kb-docs/overview"}],"evidenceTier":"verified-code","provenance":{"sourceRef":"src/rom/manifest.mjs","observedAt":"2027-01-01T00:00:00Z","versionScope":"0.1.0","sourceTrust":"first-party"}} -->
# ROM Cartridge Contract

Domain-specific workflows, parsers, and integrations ship as separate **ROM packages** instead of being built into the core `kb` tool.

## Sibling `rom.json` Manifest

A ROM package sits alongside its KB content and includes a UTF-8 LF `rom.json` manifest (`schemaVersion: 1`, formatted with 2-space indentation and capped at 4,096 bytes):

```json
{
  "schemaVersion": 1,
  "romId": "example",
  "packId": "example-pack",
  "version": "1.0.0",
  "maxTrust": "project",
  "mcpToolPrefix": "example_",
  "publicExportPolicy": "strip",
  "usesLoopbackTcp": false
}
```

Important fields:

- `romId`: Unique lowercase identifier (`^[a-z0-9][a-z0-9_-]{0,63}$`).
- `packId`: Associated KB pack namespace.
- `maxTrust`: Highest trust level the ROM may claim (`official`, `team`, `project`, `personal`, or `local`).
- `mcpToolPrefix`: Tool name prefix (`<rom>_`) so ROM tools do not collide with core `kb_*` tools.
- `secretPlane`: States whether the ROM handles credentials.
- `publicExportPolicy`: Controls what happens during public export (`allow`, `strip`, or `exclude`).
- `usesLoopbackTcp`: States whether the ROM opens a loopback TCP port. Local sockets are preferred.
- `romDataDir`: Optional relative data directory under `rom-data/...`.
- `binary` and `capabilities`: Executable name and declared capability list.

## Separate MCP Servers

Each ROM runs its own MCP server exposing `<rom>_*` tools and registers an endpoint in `endpoints.jsonl` (`stdio`, `streamable-http`, `http-sse`, or `unix-socket`). Core `kb mcp` keeps only its 5 read-only tools (or 14 tools when writes are enabled).

## CLI Commands

```sh
kb rom list --json
kb rom validate ./path/to/rom
kb rom run <romId> -- <args...>
```

See [MCP Server Guide](kb://entry/kb-docs/mcp-guide) for details on how core tools and ROM endpoints run side by side.
