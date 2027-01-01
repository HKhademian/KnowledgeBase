# KnowledgeBase (`kb`) Setup — Windows

Return to [SKILL.md](../../SKILL.md) after installing to add `kb-docs`, configure MCP, and run `kb doctor`.

## 1. Clone the Repository

Clone into a shared tools directory outside unrelated project repositories (or ask the user where to put it):

PowerShell:
```powershell
git clone https://github.com/HKhademian/knowledgebase.git "$env:USERPROFILE\.local\share\knowledgebase"
Set-Location "$env:USERPROFILE\.local\share\knowledgebase"
```

CMD:
```bat
git clone https://github.com/HKhademian/knowledgebase.git "%USERPROFILE%\.local\share\knowledgebase"
cd /d "%USERPROFILE%\.local\share\knowledgebase"
```

## 2. Check Node.js and Run `kb` (No Symlinks)

Requires Node.js `>= 20`. Do **not** create symlinks on Windows and skip `npm link`. CMD and PowerShell also ignore `#!` shebang lines, so always invoke `kb` through `node`:

PowerShell:
```powershell
node "$env:USERPROFILE\.local\share\knowledgebase\bin\kb.mjs" --version
node "$env:USERPROFILE\.local\share\knowledgebase\bin\kb.mjs" --help
```

CMD:
```bat
node "%USERPROFILE%\.local\share\knowledgebase\bin\kb.mjs" --version
node "%USERPROFILE%\.local\share\knowledgebase\bin\kb.mjs" --help
```

Pass the full `node` command path when configuring your MCP host.

## 3. Secrets and Daemon Transport

- Store Git and HTTP tokens in **Windows Credential Manager** or **Git Credential Manager (GCM)**, never in chat.
- To unlock a daemon secret reference without echoing it into chat, pipe it into `kb daemon unlock <authRef> --stdin`.
- `kb-daemon` uses a **Windows named pipe** hardened with an ACL restricted to the current user (never a TCP port).

## 4. Line Endings

- Keep Markdown, JSON, and JSONL pack files LF-only (`\n`).

## Next Step

Continue with the shared setup steps in [SKILL.md](../../SKILL.md#shared-setup-steps).
