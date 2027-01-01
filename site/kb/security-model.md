<!-- kb: {"id":"kb-docs/security-model","title":"Security Model","category":"security","tags":["security","ipc","ssrf","signing"],"phrases":["local ipc","dry run confirmation","ed25519 signing"],"updatedAt":"2027-01-01T00:00:00Z","status":"active","edges":[{"rel":"see_also","target":"kb://entry/kb-docs/mcp-guide"},{"rel":"see_also","target":"kb://entry/kb-docs/cli-reference"}],"evidenceTier":"verified-code","provenance":{"sourceRef":"src/security/ssrf-guard.mjs","observedAt":"2027-01-01T00:00:00Z","versionScope":"0.1.0","sourceTrust":"first-party"}} -->
# Security Model

KnowledgeBase refuses unapproved access and unsafe inputs by default when serving local agents and remote knowledge packs.

## Local IPC and Idle Timeouts

- `kb-daemon` binds only to a user-scoped Unix domain socket (with mode `0700` on its parent directory on POSIX) or a user-scoped named pipe on Windows. It never opens a loopback TCP port.
- The idle timeout is clamped between `10s` and `24h` (default `60m`). Unlocked credential vaults auto-lock on the same `60m` idle limit.
- Named instances (`--instance <name>`) keep separate sockets, tokens, caches, and source registries.

## Network and Filesystem Checks

- **SSRF guard**: Blocks private, loopback, link-local, and cloud metadata IP ranges during remote HTTP fetches, and checks configured `originAllowlist` entries.
- **Git runner restrictions**: Disables hooks, symlinks, submodules, and interactive prompts, and validates Git refs.
- **Mirror directory checks**: Keeps local Git mirrors inside the instance cache directory and verifies path containment before pruning or deleting files.
- **Symlink rejection**: Pack roots, entries, sidecars, workspace roots, and release pointers reject symlinks and path traversal.

## Write Confirmation and Concurrency Checks

- **Read-only MCP default**: `kb mcp` exposes only 5 read-only tools unless both `KB_MCP_ENABLE_WRITES=1` and a valid `KB_MCP_WORKSPACE_ROOT` are set.
- **Untrusted content wrapping**: Entry text returned by `kb_read` is wrapped so document text stays separate from tool instructions.
- **Two-step dry-run confirmation**: Remote changes (`static-http`, `rest-api`, and `git-remote`) require running `--dry-run` first to get a single-use 64-hex `dryRunToken`, then re-running the identical command with `--dry-run-token`.
- **Compare-and-swap saves**: `kb entry save` supports `--if-sha256 <hex>` (`expectedSha256`) and `--if-absent` to avoid overwriting concurrent edits.

## Signed Updates

`kb update --apply` verifies Ed25519 signatures against pinned release public keys and checks that release files stay inside the release directory before updating `current-release.json`.
