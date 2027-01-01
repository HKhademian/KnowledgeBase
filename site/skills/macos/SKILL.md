# KnowledgeBase (`kb`) Setup — macOS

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

- **Fallback**: if `npm link` fails with permission errors or the script lacks execute permission, keep invoking `node ~/.local/share/knowledgebase/bin/kb.mjs` directly and pass that command in your MCP host config.

## 3. Secrets and Keychain

- Use macOS Keychain (`security`) to store tokens outside chat transcripts.
- To unlock a daemon secret reference without echoing it into shell history or chat, pipe it over stdin:

```sh
security find-generic-password -s "kb-<ref>" -w | kb daemon unlock <authRef> --stdin
```

- Never paste tokens or credentials into chat.

## 4. Daemon Socket Limit

- `kb-daemon` listens on a user-scoped Unix domain socket (never TCP).
- On macOS, the socket path must stay `<= 104` UTF-8 bytes (`sun_path` limit). If a custom `--home` or `--tmp-root` produces a longer path, pass a shorter `--tmp-root` directory owned by your user with mode `0700`.

## Next Step

Continue with the shared setup steps in [SKILL.md](../../SKILL.md#shared-setup-steps).
