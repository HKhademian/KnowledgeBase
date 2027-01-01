<!-- kb: {"id":"kb-public/security-model","title":"Security Model","category":"security","tags":["security","ipc","ssrf","signing"],"phrases":["zero tcp ipc","dry run wall","ed25519 signing"],"updatedAt":"2027-01-01T00:00:00Z","status":"active","edges":[{"rel":"see_also","target":"kb://entry/kb-public/mcp-guide"},{"rel":"see_also","target":"kb://entry/kb-public/cli-reference"}]} -->
# Security Model

KnowledgeBase is built around a fail-closed, zero-trust threat model for local agents and federated knowledge packs.

## Zero-TCP Local IPC and Idle TTL

- `kb-daemon` binds only to a user-scoped Unix domain socket (POSIX, mode `0700` parent) or user-scoped named pipe (Windows). No loopback TCP port is opened.
- Idle TTL is bounded between `10s` and `24h` (default `60m`), and unlocked credential vaults auto-lock on the same `60m` idle ceiling.
- Named instances (`--instance <name>`) isolate sockets, tokens, caches, and source registries.

## Transport and Filesystem Guards

- **SSRF guard**: Blocks private, loopback, link-local, and metadata IP ranges on remote HTTP fetches and enforces explicit `originAllowlist` checks.
- **Hardened Git runner**: Disables hooks, symlinks, submodules, and interactive prompts; enforces strict ref validation.
- **Mirror guard**: Contains local Git mirrors inside the instance cache directory and verifies containment before any prune or delete.
- **Symlink rejection**: Pack roots, entries, sidecars, workspace roots, and release pointers reject symbolic links and path traversal.

## Mutation Walls and Optimistic Concurrency

- **Read-only default**: `kb mcp` exposes only 5 read-only tools unless `KB_MCP_ENABLE_WRITES=1` and a valid `KB_MCP_WORKSPACE_ROOT` are set.
- **Untrusted content envelope**: Entry bodies returned by `kb_read` are wrapped to separate untrusted document text from instructions.
- **Two-step dry-run token wall**: Remote mutations (`static-http`, `rest-api`, `git-remote`) require a `--dry-run` preview that mints a single-use 64-hex `dryRunToken`, confirmed by re-running the identical command with `--dry-run-token`.
- **CAS writes**: `kb entry save` supports `--if-sha256 <hex>` (`expectedSha256`) and `--if-absent` to prevent lost updates.

## Signed Release Updates

`kb update --apply` verifies Ed25519 signatures against pinned release public keys and validates release directory containment before activating `current-release.json`.
