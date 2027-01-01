# KnowledgeBase (`kb`) Setup — Linux

Return to [SKILL.md](../../SKILL.md) after installing to add `kb-docs`, configure MCP, and run `kb doctor`.

## 1. Clone the Repository

Clone into a shared tools directory outside unrelated project repositories (or ask the user where to put it):

```sh
git clone https://github.com/HKhademian/knowledgebase.git ~/.local/share/knowledgebase
cd ~/.local/share/knowledgebase
```

## 2. Check Node.js and Install `kb`

Requires Node.js `>= 20`. Verify the CLI runs:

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

## 3. Secrets: Desktop vs Headless

- **Desktop session (`libsecret`)**: retrieve secrets from the keyring with `secret-tool` and pipe them into `kb daemon unlock`:

```sh
secret-tool lookup service kb ref <authRef> | kb daemon unlock <authRef> --stdin
```

- **Headless server (no keyring daemon)**: unlock the local scrypt-protected secret via stdin from a secure prompt or file descriptor outside chat transcripts:

```sh
kb daemon unlock <authRef> --stdin
```

- Never paste tokens or credentials into chat.

## 4. Daemon Socket Limit

- `kb-daemon` listens on a user-scoped Unix domain socket (never TCP).
- Keep the socket path within `<= 104` UTF-8 bytes for portability. If a custom `--home` or `--tmp-root` produces a longer path, pass a shorter `--tmp-root` directory owned by your user with mode `0700`.

## Next Step

Continue with the shared setup steps in [SKILL.md](../../SKILL.md#shared-setup-steps).
