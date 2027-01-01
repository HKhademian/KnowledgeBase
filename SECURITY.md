# Security Policy

## Supported Branch

Security fixes are maintained on the `dev` branch.

| Branch | Supported |
| ------ | --------- |
| `dev`  | Yes       |

## Reporting a Vulnerability

Do not open a public GitHub issue for security vulnerabilities.

Instead, send a private report through **GitHub Private Vulnerability Reporting**:

- **Report URL**: <https://github.com/HKhademian/knowledgebase/security/advisories/new>

Please include:

- A description of the issue and the affected component (CLI, `kb-daemon` IPC, MCP server, HTTP/Git/mirror guard, updater, or pack/URI parser).
- Steps to reproduce or a minimal proof of concept.
- The likely impact and any suggested fix.

## Scope

In scope:

- Bypassing local IPC isolation, socket permissions, or instance boundaries.
- Bypassing SSRF, Git runner, mirror path, symlink, or workspace directory checks.
- Bypassing the read-only MCP default or the two-step dry-run confirmation for remote changes.
- Bypassing Ed25519 release signature checks or release directory containment checks.
- Script injection or XSS in the static site (`site/`) or issues in the `kb://` URI parser.

Out of scope:

- Issues that require prior local code execution as the same OS user outside the documented boundaries.
- Social engineering or denial-of-service attacks against third-party services.

## Response Times

- We aim to acknowledge reports within **5 business days**.
- We will send updates on triage and fix timelines as investigation proceeds.
- Coordinated public disclosure happens only after a fix is ready and approved by the Maintainer.
