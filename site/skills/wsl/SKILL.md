# KnowledgeBase (`kb`) Setup — WSL

This guide applies to both WSL1 and WSL2. Return to [SKILL.md](../../SKILL.md) after installing to add `kb-docs`, configure MCP, and run `kb doctor`.

## 1. Clone the Repository

Clone onto the Linux filesystem inside WSL (avoid `/mnt/c` for better performance and POSIX permissions):

```sh
git clone https://github.com/HKhademian/knowledgebase.git ~/.local/share/knowledgebase
cd ~/.local/share/knowledgebase
```

## 2. Check Node.js and Install `kb`

Requires Node.js `>= 20` installed inside WSL. Verify the CLI runs:

```sh
node ~/.local/share/knowledgebase/bin/kb.mjs --version
node ~/.local/share/knowledgebase/bin/kb.mjs --help
```

- **Global command (recommended when npm's global prefix is writable)**:

```sh
npm link
kb --version
```

- **Direct shebang (no symlink in npm's global bin)**:

```sh
~/.local/share/knowledgebase/bin/kb.mjs --version
```

- **Fallback**: if `npm link` fails with permission errors, keep invoking `node ~/.local/share/knowledgebase/bin/kb.mjs` directly and pass that command in your MCP host config.

## 3. Secrets: Credential Manager Interop vs OIDC Fallback

- **Windows interop enabled**: reuse **Windows Credential Manager** via Git Credential Manager interop when available, and pipe secret values into `kb daemon unlock <authRef> --stdin`.
- **Interop unavailable or headless WSL**: use the **OIDC Device-Code** flow when authenticating to a supporting remote, or unlock a local daemon secret via `kb daemon unlock <authRef> --stdin`.
- Never paste tokens or credentials into chat.

## 4. Daemon Socket Limit

- `kb-daemon` listens on a user-scoped Unix domain socket inside WSL (never TCP).
- Keep the socket path within `<= 104` UTF-8 bytes. If a custom `--home` or `--tmp-root` produces a longer path, pass a shorter `--tmp-root` directory owned by your user with mode `0700`.

## Next Step

Continue with the shared setup steps in [SKILL.md](../../SKILL.md#shared-setup-steps).
