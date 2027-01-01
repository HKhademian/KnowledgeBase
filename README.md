<img src="assets/icon.svg" width="64" height="64" alt="KnowledgeBase icon">

# KnowledgeBase

**KnowledgeBase (`kb`)** stores, indexes, and searches Markdown knowledge packs. It runs on Node.js (`>= 20`) and uses only the Node.js standard library, with no runtime npm dependencies.

Packs can live in local directories, static HTTP servers, REST APIs, or Git repositories. You can access them from the CLI, through a local daemon (`kb-daemon`), or through a stdio MCP server.

## How It Works

- **No runtime dependencies**: Uses only built-in Node.js modules.
- **Markdown documents, JSONL indexes**: Document text stays in UTF-8 Markdown files with LF line endings. Single-object JSON manifests and generated `index/*.jsonl` tables store only metadata, hashes, and `kb://` links.
- **Read indexes before bodies**: Clients search compact indexes first and fetch full document text only when needed, within explicit byte and token limits.
- **Local-only IPC and default guards**: `kb-daemon` listens on a user-scoped Unix domain socket or Windows named pipe with an idle timeout (`10s` to `24h`, default `60m`). Network and Git commands validate origins and paths, remote changes require two-step dry-run confirmation tokens, entry saves support `expectedSha256` checks, and updates verify Ed25519 signatures.
- **Separate ROM packages**: Domain-specific tooling lives in sibling `rom.json` packages with their own `<rom>_*` MCP servers instead of being added to the core CLI.

## Quickstart

Node.js `>= 20` is required. Use is subject to a separate written agreement; see [LICENSE](LICENSE).

```sh
node bin/kb.mjs --version
node bin/kb.mjs --help
node bin/kb.mjs doctor
```

Run the test suite:

```sh
npm test
```

## Command Overview

- **Catalog and packs**: `kb catalog list|brief|facets|context`, `kb pack lint`, `kb index rebuild`
- **Sources and entries**: `kb source list|init|add|update|doctor|remove|pin|toggle`, `kb entry search|read|save|remove`, `kb sync`
- **Daemon and instances**: `kb instance bind|unbind|bindings`, `kb daemon start|status|stop|list|prune|unlock|lock`
- **ROM packages**: `kb rom list|validate|run`
- **MCP server**: `kb mcp` exposes 5 read-only tools by default (`kb_sources_list`, `kb_search`, `kb_read`, `kb_context`, `kb_source_doctor`). Setting both `KB_MCP_ENABLE_WRITES=1` and a valid `KB_MCP_WORKSPACE_ROOT` enables the full 14-tool surface.

## Website and Documentation Pack

- **Home page**: https://hkhademian.github.io/knowledgebase/ (`site/index.html`)
- **Documentation browser**: https://hkhademian.github.io/knowledgebase/explore.html (`site/explore.html`)
- **Agent setup guide**: [SKILL.md](https://hkhademian.github.io/knowledgebase/SKILL.md)
- **Directory for agents**: [llms.txt](https://hkhademian.github.io/knowledgebase/llms.txt)
- **Static documentation pack**: [`./site/kb/README.md`](site/kb/README.md)

## Security

Report security vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

## License and Terms

Copyright (c) 2026-2027 Hossain Khademian. All rights reserved.

KnowledgeBase is **All Rights Reserved** proprietary software. No license, right, or permission is granted to use, run, copy, modify, or redistribute this project or its materials without a separate prior written agreement signed by the Maintainer.

- [All Rights Reserved License](LICENSE)
- [Access and Notice Terms](TERMS_OF_USE.md)
- [Security Policy](SECURITY.md)

For licensing inquiries, contact the Maintainer through GitHub: https://github.com/HKhademian.
