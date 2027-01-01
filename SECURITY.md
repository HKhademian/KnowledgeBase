# Security Policy

## Supported Branch

Security fixes are maintained on the `dev` branch.

| Branch | Supported |
| ------ | --------- |
| `dev`  | Yes       |

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Report suspected vulnerabilities privately by emailing:

- **Contact**: Hossain Khademian (`HKhademian@users.noreply.github.com`)
- **Subject**: `[KnowledgeBase Security] <short summary>`

Include:

- A clear description of the issue and affected component (CLI, `kb-daemon` IPC, MCP server, transport/SSRF/Git/mirror guard, updater, or pack/URI parser).
- Steps to reproduce or a minimal proof of concept.
- Potential security impact and any suggested remediation.

## Scope

In scope:

- Bypass of zero-TCP IPC isolation, socket permissions, or instance boundaries.
- Bypass of SSRF, Git runner, mirror containment, symlink rejection, or workspace containment checks.
- Bypass of the MCP read-only default profile or two-step dry-run mutation wall.
- Bypass of Ed25519 release signature or release-pointer containment verification.
- Injection or XSS in the static site (`site/`) or `kb://` URI parser.

Out of scope:

- Issues requiring prior local code execution as the same OS user outside documented containment boundaries.
- Social engineering or denial-of-service against third-party infrastructure.

## Response Expectations

- Acknowledgement of receipt within **5 business days**.
- Triage and remediation timeline updates as investigation progresses.
- Coordinated disclosure only after a fix is available and approved by the Maintainer.
