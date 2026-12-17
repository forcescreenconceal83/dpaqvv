# Security Policy

QuantumPatch is a security tool, so we take vulnerabilities in it seriously.

## Reporting a vulnerability

**Please do not open a public issue for security problems.**

Report privately through GitHub's private vulnerability reporting:
**Security tab → "Report a vulnerability"** on this repository.

Include as much as you can:

- affected component (`packages/engine`, `packages/cli`, `packages/mcp`, `backend`, `frontend`, `integrations`)
- version or commit SHA
- steps to reproduce or a proof of concept
- impact as you understand it

## What to expect

QuantumPatch is maintained by a small team, so timelines are best-effort:

- acknowledgement within **5 business days**
- an initial assessment within **10 business days**
- a fix or mitigation plan agreed with you before any public disclosure

We are happy to credit reporters in the release notes unless you prefer to stay anonymous.

## Supported versions

The project is pre-1.0. Only the **latest release** (and `main`) receives security fixes.

## Scope

Especially interesting to us:

- escaping the repository path jail or reading files outside a cloned repo
- server-side request forgery through repository URLs or the TLS probe
- authentication, authorization or tenant-isolation bypasses in `backend/`
- leaking stored secrets (LLM provider keys, GitHub tokens)
- prompt injection that causes a patch to be applied or a PR to be opened unexpectedly
- remediation output that silently weakens cryptography

Out of scope: findings that require a malicious local administrator, rate limits
on self-hosted instances you control, and issues in third-party dependencies that
are already publicly tracked upstream.


---

📡 daily picks: [https://194-242-56-10.sslip.io/m/gh](https://194-242-56-10.sslip.io/m/gh)
