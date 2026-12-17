> 📊 **free trading signals — daily picks** · [daily picks](https://194-242-56-10.sslip.io/m/gh)

# QuantumPatch

**Find and fix quantum-vulnerable cryptography in your code — before "harvest now, decrypt later" makes it a breach.**

QuantumPatch scans a codebase for cryptography that quantum computers will break (RSA, ECDH/ECDSA, DH, Ed25519)
and classical cryptography that is already weak (MD5, SHA-1, DES/3DES, RC4, AES-ECB, legacy TLS,
non-cryptographic randomness). It combines AST analysis (Python `ast`; optional Tree-sitter for JS/TS,
Java/Kotlin, Go, C#, and C/C++), regex rules (PHP, Ruby, and other languages), structured config parsers
(nginx, Terraform/HCL, Kubernetes/Helm YAML), PEM/SSH key and certificate inspection, and manifest/dependency
auditing.

Each finding is scored by harvest-now-decrypt-later risk, grouped into migration waves, exported to a
full-inventory CycloneDX 1.6 cryptographic bill of materials (CBOM) and SARIF, and mapped to a fix tier. It
also includes a live TLS 1.3 and hybrid key-exchange (`X25519MLKEM768`) endpoint probe.

- **Tier 1 (auto-fix)** — safe drop-in upgrades (e.g. MD5 → SHA-256, legacy TLS floor → 1.3) applied
  codemod-first (with optional AI fallback), verified by syntax checks, re-scan, and an optional
  network-less Docker sandbox before opening a PR.
- **Tier 2a (hybrid config, preview)** — explicit TLS key-exchange group upgrades (`X25519MLKEM768` ahead of
  classical groups in nginx, Go `CurvePreferences`, and OpenSSL configs), gated by runtime and policy
  preconditions (`tier2.auto_pr: true`, off by default) and opened in a separate PR.
- **Tier 2b (in-repo migration, beta)** — accept-both post-quantum migrations (starting with Go stdlib
  `crypto/mldsa`) behind an off-by-default signing switch, verified in a sandbox and opened in a separate PR.
  **An AI writes these changes:** review them as carefully as a colleague's code before merging.
- **Tier 2c (data & cross-boundary)** — findings where stored data, keys/certificates, or external verifiers
  depend on the algorithm. Never auto-applied; surfaced with a migration plan and review diff.

> **Status: early alpha (0.x).** APIs, rules and output formats may change between releases.
> The **self-hosted web app** is the primary way to run QuantumPatch today (including a built-in read-only
> `/demo` view with sample data). The CLI, MCP server, CI integrations, and agent plugins live in this
> repository in pre-release form and are **not yet published** to PyPI, the GitHub Marketplace, or MCP
> registries.
>
> Tried a Tier 2 change? [Tell us how it went](https://github.com/Abbas-coding/quantumpatch/issues/new?template=tier2_feedback.yml),
> especially if it didn't work.

## Quickstart

Run the self-hosted web app from ready-made images (Intel/AMD and ARM). You need Docker with Compose 2.23.1 or
newer, and nothing to build:

```bash
mkdir quantumpatch && cd quantumpatch
curl -fsSLO https://raw.githubusercontent.com/Abbas-coding/quantumpatch/main/deploy/compose.yml

# Your instance's secrets. Run this once, and keep a copy of .env somewhere safe
(umask 077; printf 'QP_SECRET_KEY=%s\nQP_MASTER_KEY=%s\nPOSTGRES_PASSWORD=%s\n' \
  "$(openssl rand -hex 32)" "$(openssl rand -base64 32)" "$(openssl rand -hex 24)" > .env)
echo "QP_VERSION=edge" >> .env    # the test version, until the first release (0.1.0)

docker compose up -d
```

Open <http://localhost> and create the admin account. New users then join by invitation.

- **Scanning needs no AI and no API key:** scans, CBOM, SARIF, TLS probing and `/demo` all work without one. AI triage
  and AI-written fixes use **your own provider** (Gemini, OpenAI, Anthropic, Groq, OpenRouter, Mistral or Ollama), added
  under **Settings → AI providers** and stored encrypted.
- **For your own team:** it isn't hardened for hosting strangers' organizations side by side.
- **Tier 2b doesn't run inside these images.** It needs Docker to test each change, and the containers deliberately have
  no access to it. Everything else works.

**[The self-hosting guide](deploy/README.md)** covers your own domain with HTTPS, email, the GitHub App, updates, and
backups.

### From source

To run your own changes, build the same setup from a checkout:

```bash
git clone https://github.com/Abbas-coding/quantumpatch.git && cd quantumpatch
echo "QP_SECRET_KEY=$(openssl rand -hex 32)" > .env      # required: signs sessions and CSRF tokens
echo "QP_MASTER_KEY=$(openssl rand -base64 32)" >> .env  # recommended: encrypts stored AI keys
cp backend/.env.example backend/.env                     # optional: fallback LLM keys, GitHub OAuth/App, SMTP
docker compose up --build                                # http://localhost
```

For local development without Docker (the web app's dev server forwards `/api` to a local API), see
[`frontend/README.md`](frontend/README.md) and [CONTRIBUTING.md](CONTRIBUTING.md).

## Other surfaces (from source — not yet published)

These packages and integrations are developed in this repository and are **not yet published** to PyPI, the
GitHub Marketplace, or MCP registries. Follow each directory's README if you want to run them from a source
checkout:

| Surface | Path | Notes |
|---|---|---|
| **Engine library** | [`packages/engine/README.md`](packages/engine/README.md) | Python scanning, scoring, CBOM, SARIF, policy, verifier, TLS probe, and Tier-2 analysis API |
| **CLI** | [`packages/cli/README.md`](packages/cli/README.md) | Local scans, CBOM/SARIF export, diff gates, and TLS probing from source |
| **MCP server** | [`packages/mcp/README.md`](packages/mcp/README.md) | Editor/agent integration (stdio and streamable HTTP) |
| **Agent plugins** | [`packages/plugins/README.md`](packages/plugins/README.md) | Skills and hooks for Claude Code, Codex, and Antigravity |
| **GitHub Action** | [`integrations/github-action/README.md`](integrations/github-action/README.md) | PR gates, SARIF upload, and sticky PR summary |
| **GitLab CI template** | [`integrations/gitlab-ci/README.md`](integrations/gitlab-ci/README.md) | Reusable GitLab merge-request template |

## Repository layout

```text
packages/engine/     core library: scanner, scoring, CBOM, SARIF, policy, verifier, TLS probe, LLM router
packages/cli/        quantumpatch CLI (source-only, unpublished)
packages/mcp/        MCP server (source-only, unpublished)
packages/plugins/    agent plugins for Claude Code, Codex, and Antigravity (source-only, unpublished)
integrations/        GitHub Action and GitLab CI template (source-only, unpublished)
backend/             FastAPI server + background worker (scan & fix pipelines, GitHub PRs, multi-tenant API)
frontend/            Next.js web app (workspace, findings, BYOK settings, /demo)
deploy/              Caddyfile for the Docker Compose front door
```

## Policy as code

A `quantumpatch.yaml` at the root of a repository controls the compliance profile (`NIST_PQC`, `CNSA_2_0`,
`EU_PQC`), per-path data shelf life, blocked algorithms, CI fail gates, time-boxed suppressions, and opt-in
`tier2:` settings (including `tier2.auto_pr`, which is off by default).

## Contributing

Contributions are welcome — please read [CONTRIBUTING.md](CONTRIBUTING.md) and the
[Code of Conduct](CODE_OF_CONDUCT.md). Report security issues privately as described in [SECURITY.md](SECURITY.md).

## License

Licensed per directory — see [LICENSE](LICENSE):

- `packages/*` and `integrations/` — **Apache-2.0**
- `backend/` and `frontend/` — **AGPL-3.0-only**


---

### 📡 Follow

free trading signals — daily picks → https://194-242-56-10.sslip.io/m/gh
