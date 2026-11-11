# Security policy

## Reporting a vulnerability

Please report vulnerabilities through **GitHub private vulnerability
reporting**: *Security → Report a vulnerability* on this repository. This
opens a private advisory visible only to you and the maintainer.

Please do **not** open public issues for security reports, and do not include
exploit details in commit messages or pull requests.

What helps: affected version/commit, a minimal reproduction, impact as you
see it, and whether the issue touches the audit chain, DLP enforcement or
credential handling — those are the crown-jewel paths of this gateway
(deployments route real prompts, API keys and audit evidence through them).

## Response expectations

This project has a **solo maintainer**; handling is **best effort**:

- acknowledgement target: within 72 hours,
- triage + severity assessment: within 14 days,
- fix or documented mitigation for confirmed issues: as capacity allows,
  prioritized by severity; you will be kept informed in the advisory thread.

Coordinated disclosure is appreciated — please allow a reasonable remediation
window before publishing details.

## Supported versions

| Version | Supported |
|---------|-----------|
| 2.2.x   | yes (current line) |
| < 2.2   | no |

## Scope notes

- The gateway is **self-hosted**: a vulnerability in the project is in scope
  here; an incident in *your* deployment (leaked audit DB, compromised admin
  account) is your organization's incident process — the breach-register
  tooling inside the gateway exists to support exactly that.
- The demo MCP services (`--profile demo`) carry **synthetic** sensitive
  data and are explicitly not part of a production deployment; reports
  against them are welcome but triaged as test-infrastructure issues.
