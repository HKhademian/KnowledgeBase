<img src="assets/icon.svg" width="64" height="64" alt="KnowledgeBase icon">

# KnowledgeBase

**KnowledgeBase (`kb`)** is a domain-agnostic, local-first, zero-trust knowledge microkernel written in pure Node.js (`>= 20`) with zero external runtime dependencies.

It unifies Markdown knowledge packs across static filesystems, static HTTP hosts, REST APIs, and Git repositories behind a single CLI, a zero-TCP local IPC daemon (`kb-daemon`), and a stdio MCP server.

## Design Principles

- **Zero runtime dependencies**: Pure Node.js standard library only.
- **Markdown-only prose**: Human prose lives strictly in UTF-8 LF `.md` files; JSONL manifests and derived `index/*.jsonl` files store only lean metadata, hashes, and `kb://` links.
- **Progressive disclosure**: Query compact indexes first and fetch entry bodies only on demand within explicit byte and token budgets.
- **Fail-closed security**: User-scoped Unix socket / Windows named pipe IPC (`10s..24h` idle TTL, default `60m`), SSRF/Git/mirror guards, two-step dry-run tokens for remote mutations, `expectedSha256` CAS writes, and Ed25519 signed updates.
- **Mountable ROM ecosystem**: Domain-specific tooling ships as sibling `rom.jsonl` cartridges with separate `<rom>_*` MCP servers.

## Quickstart

Requires Node.js `>= 20` (subject to an applicable written agreement; see [LICENSE](LICENSE)):

```sh
node bin/kb.mjs --version
node bin/kb.mjs --help
node bin/kb.mjs doctor
```

Run the test suite:

```sh
npm test
```

## CLI and MCP Overview

- **Catalog & Packs**: `kb catalog list|brief|facets|context`, `kb pack lint`, `kb index rebuild`
- **Sources & Entries**: `kb source list|init|add|update|doctor|remove|pin|toggle`, `kb entry search|read|save|remove`, `kb sync`
- **Daemon & Instances**: `kb instance bind|unbind|bindings`, `kb daemon start|status|stop|list|prune|unlock|lock`
- **ROMs**: `kb rom list|validate|run`
- **MCP Server**: `kb mcp` exposes 5 read-only tools by default (`kb_sources_list`, `kb_search`, `kb_read`, `kb_context`, `kb_source_doctor`). Setting both `KB_MCP_ENABLE_WRITES=1` and a valid `KB_MCP_WORKSPACE_ROOT` opts into the full 14-tool surface.

## Public Website & Live KB Pack

- **Live site**: https://hkhademian.github.io/knowledgebase/
- **Agent setup skill**: [SKILL.md](https://hkhademian.github.io/knowledgebase/SKILL.md)
- **Machine directory**: [llms.txt](https://hkhademian.github.io/knowledgebase/llms.txt)
- **Local source**: [`./site/`](site/index.html) and dogfooded documentation pack [`./site/kb/README.md`](site/kb/README.md)

## Security

Please report security vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

## Licensing & Terms

Copyright (c) 2026-2027 Hossain Khademian. All rights reserved.

KnowledgeBase is **All Rights Reserved** proprietary software. No license, right, or permission is granted to use, execute, copy, modify, or redistribute this project or its materials without a separate prior written agreement signed by the Maintainer.

- [All Rights Reserved License](LICENSE)
- [Access and Notice Terms](TERMS_OF_USE.md)
- [Security Policy](SECURITY.md)

For written licensing inquiries, contact the Maintainer via the Maintainer's GitHub profile (https://github.com/HKhademian).
