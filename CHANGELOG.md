# Changelog

All notable changes to the QuantumPatch packages (`quantumpatch`, the command line; `quantumpatch-engine`; and `quantumpatch-mcp`) are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and all three packages share a single [Semantic Versioning](https://semver.org/) version number.

## [Unreleased]

### Changed
- The command line package is called `quantumpatch` (it was `quantumpatch-cli` before anything was published).
- The CLI and the MCP server install the Tree-sitter parsers by default (the engine keeps them optional).

### Fixed
- SARIF reports linked to an unrelated GitHub account; they now link to this project. CBOMs carry the real QuantumPatch version, and no longer invent a repository address for local folders.
- CLI: a failed policy gate is explained even when the report goes to a file, and written files are named.
- MCP: tools say what was wrong with a call instead of only "Error executing tool".

### Added
- Install instructions for the CLI and the MCP server.
- Self-hosted images for Intel/AMD and ARM (`.github/workflows/images.yml`), started from one file (`deploy/compose.yml`, guide in `deploy/README.md`); each image must pass `deploy/smoke_test.py` before it is published.
- Dry-run release workflow (`.github/workflows/release.yml`) with unified version verification, wheel/sdist builds, `twine check --strict`, GitHub build provenance attestations, and PyPI Trusted Publishing setup (real PyPI publishing remains disabled until final project naming is confirmed).
- Non-root, multi-stage, digest-pinned CLI container image (`packages/cli/Dockerfile`).
- Release hygiene verifier (`integrations/release/check_release.py`) enforcing unified versions across `engine`, `cli`, and `mcp` plus clean wheel contents.

### Security
- **Supply chain & CI:** least-privilege `permissions: contents: read`, 40-char SHA-pinned GitHub Actions, digest-pinned Docker base images, CodeQL, `pip-audit`, `npm audit`, full-history Gitleaks secret scanning, and report-only Trivy scans.
- **CI integrations:** base-branch `quantumpatch.yaml` enforcement (covering `gates`, `suppressions`, and `tier2`), `--` path safety, graceful fork-PR handling, SARIF 5,000-result cap, and Markdown comment sanitization/truncation.
- **Distribution packages:** MCP Streamable HTTP `Origin` validation, 1 MiB body-size cap (including chunked bodies), per-API-key rate limiting, no API-key logging, optional `--allowed-roots` workspace jail, CLI `fix` symlink/path-escape rejection and broken-Docker resilience, and hardened fail-open plugin post-edit hooks.
- **Engine TLS probe:** pinned TLS connections to the DNS-validated IP addresses to prevent DNS rebinding.

## [0.1.0] - 2026-12-20

### Added
- Initial open-source release of `quantumpatch-engine`, `quantumpatch`, `quantumpatch-mcp` (stdio + authenticated Streamable HTTP), multi-agent plugins (Claude Code, Codex, Antigravity), GitHub Action, and GitLab CI template (Apache-2.0).
- Tree-sitter AST + regex PQC scanner (Python, JS/TS, Go, Java, Kotlin, C#, C/C++), Tier-1 deterministic codemods with Docker sandbox verification, Tier-2a/2b/2c migration assessments, CycloneDX 1.6 CBOM, SARIF 2.1.0, and live TLS 1.3 `X25519MLKEM768` probing.
