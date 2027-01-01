<!-- kb: {"id":"kb-public/overview","title":"KnowledgeBase Overview","category":"architecture","tags":["overview","microkernel","design"],"phrases":["kb microkernel","local first knowledgebase"],"updatedAt":"2027-01-01T00:00:00Z","status":"active","edges":[{"rel":"see_also","target":"kb://entry/kb-public/quickstart"},{"rel":"see_also","target":"kb://entry/kb-public/pack-format"}]} -->
# KnowledgeBase Overview

KnowledgeBase (`kb`) is a domain-agnostic, local-first, zero-trust knowledge microkernel written in pure Node.js (`>= 20`) with zero external runtime dependencies.

It unifies Markdown knowledge packs across static filesystems, static HTTP hosts, REST APIs, and Git repositories behind a single CLI, a local IPC daemon (`kb-daemon`), and a stdio MCP server.

## Design Invariants

- **Zero runtime dependencies**: Pure Node.js standard library only. Cold starts stay fast and supply-chain surface stays minimal.
- **Markdown-only prose**: Human-readable prose lives strictly in `.md` files. JSONL manifests and derived indexes hold only structured metadata, hashes, and links.
- **Progressive disclosure**: Clients query compact JSONL indexes first and fetch entry bodies only on demand, with explicit byte and token budgets.
- **Trust hierarchy**: Packs declare a trust tier (`official`, `team`, `project`, `personal`, `local`) that governs precedence and tombstone authority.
- **Local-first, zero-TCP IPC**: `kb-daemon` listens on a user-scoped Unix domain socket (or Windows named pipe) with an idle TTL rather than a loopback TCP port.
- **Mountable ROM ecosystem**: Domain-specific tooling lives in sibling `rom.jsonl` cartridges rather than bloating the core microkernel.

## Where to Go Next

- Start with [Quickstart](kb://entry/kb-public/quickstart) to verify the CLI and mount a pack.
- Inspect commands in [CLI Reference](kb://entry/kb-public/cli-reference).
- Connect an MCP host using [MCP Server Guide](kb://entry/kb-public/mcp-guide).
- Review the file contract in [Pack Format](kb://entry/kb-public/pack-format) and [kb:// URI Grammar](kb://entry/kb-public/kb-uri).
- Read [ROM Cartridge Contract](kb://entry/kb-public/rom-contract) and [Security Model](kb://entry/kb-public/security-model).
