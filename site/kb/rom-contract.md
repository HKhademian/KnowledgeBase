<!-- kb: {"id":"kb-public/rom-contract","title":"ROM Cartridge Contract","category":"architecture","tags":["rom","extensibility","plugins"],"phrases":["rom jsonl","cartridge contract","zero monolith"],"updatedAt":"2027-01-01T00:00:00Z","status":"active","edges":[{"rel":"see_also","target":"kb://entry/kb-public/mcp-guide"},{"rel":"see_also","target":"kb://entry/kb-public/overview"}]} -->
# ROM Cartridge Contract

KnowledgeBase stays domain-agnostic by delegating specialized workflows, parsers, and external integrations to mountable **ROM cartridges**. The core microkernel never absorbs domain-specific logic.

## Sibling `rom.jsonl` Manifest

A ROM pack sits alongside its KB content and declares a single-line `rom.jsonl` manifest (`schemaVersion: 1`):

```json
{"schemaVersion":1,"romId":"example","packId":"example-pack","version":"1.0.0","maxTrust":"project","mcpToolPrefix":"example_","publicExportPolicy":"strip","usesLoopbackTcp":false}
```

Key schema fields:

- `romId`: Unique lowercase identifier (`^[a-z0-9][a-z0-9_-]{0,63}$`).
- `packId`: Associated KB pack namespace.
- `maxTrust`: Ceiling on trust tier the ROM may claim (`official`, `team`, `project`, `personal`, `local`).
- `mcpToolPrefix`: Dedicated tool prefix (`<rom>_`) preventing collisions with `kb_*` core tools.
- `secretPlane`: Declares whether the ROM handles credentials.
- `publicExportPolicy`: Controls public export behavior (`allow`, `strip`, or `exclude`).
- `usesLoopbackTcp`: Explicit declaration; zero-TCP is preferred.
- `romDataDir`: Optional relative data directory rooted under `rom-data/...`.
- `binary` and `capabilities`: Declared executable name and bounded capability list.

## Separate MCP Servers

Each ROM runs its own MCP server exposing `<rom>_*` tools and registers an endpoint in `endpoints.jsonl` (`stdio`, `streamable-http`, `http-sse`, or `unix-socket`). Core `kb mcp` stays strictly within its 5-tool read-only / 14-tool write budget.

## CLI Lifecycle

```sh
kb rom list --json
kb rom validate ./path/to/rom
kb rom run <romId> -- <args...>
```

See [MCP Server Guide](kb://entry/kb-public/mcp-guide) for how core tools and ROM endpoints coexist.
