<!-- kb: {"id":"kb-public/overview","title":"KnowledgeBase Overview","category":"architecture","tags":["overview","core","design"],"phrases":["local knowledge base","markdown packs"],"updatedAt":"2027-01-01T00:00:00Z","status":"active","edges":[{"rel":"see_also","target":"kb://entry/kb-public/quickstart"},{"rel":"see_also","target":"kb://entry/kb-public/pack-format"}]} -->
# KnowledgeBase Overview

KnowledgeBase (`kb`) stores, indexes, and searches Markdown knowledge packs. It runs on Node.js (`>= 20`) and uses only the Node.js standard library, with no runtime npm dependencies.

Packs can live in local directories, static HTTP servers, REST APIs, or Git repositories. You can access them from the CLI, through a local background daemon (`kb-daemon`), or through a stdio MCP server.

## Core Rules

- **No runtime dependencies**: Uses only built-in Node.js modules, which keeps startup fast and avoids third-party runtime packages.
- **Markdown for prose, JSONL for metadata**: Document text stays in `.md` files. Single-object JSON manifests and generated JSONL indexes store only structured metadata, hashes, and links.
- **Search indexes before reading bodies**: Clients query compact JSONL indexes first and fetch document text only when needed, within explicit byte and token limits.
- **Trust levels**: Each pack declares a trust level (`official`, `team`, `project`, `personal`, or `local`) that controls precedence and deletion authority.
- **Local sockets only**: `kb-daemon` listens on a user-scoped Unix domain socket or Windows named pipe with an idle timeout instead of opening a TCP port.
- **Separate extension packages**: Domain-specific tools live in sibling `rom.json` packages rather than inside the core `kb` program.

## Where to Go Next

- Start with [Quickstart](kb://entry/kb-public/quickstart) to check the CLI and add a pack.
- Look up commands in [CLI Reference](kb://entry/kb-public/cli-reference).
- Connect an MCP host using [MCP Server Guide](kb://entry/kb-public/mcp-guide).
- Read the file format in [Pack Format](kb://entry/kb-public/pack-format) and [kb:// URI Grammar](kb://entry/kb-public/kb-uri).
- Read [ROM Cartridge Contract](kb://entry/kb-public/rom-contract) and [Security Model](kb://entry/kb-public/security-model).
