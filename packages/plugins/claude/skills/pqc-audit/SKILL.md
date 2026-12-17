---
name: pqc-audit
description: Scan a workspace or git diff for weak and quantum-vulnerable cryptography and explain the risk by migration wave. Use when auditing a repository for post-quantum readiness.
argument-hint: "[--diff <ref>] [--profile NIST_PQC|CNSA_2_0|EU_PQC] [--shelf-life <years>]"
allowed-tools:
  - Read
  - Grep
  - Glob
  - mcp__quantumpatch__scan_workspace
  - mcp__quantumpatch__scan_git_diff
  - mcp__quantumpatch__audit_crypto_dependencies
  - mcp__quantumpatch__probe_tls_endpoint
---

# Post-Quantum Cryptography Audit (Claude Code)

Audit the current repository (or a specific git diff) for classical weak cryptography and quantum-vulnerable algorithms in read-only mode. For NIST targets and wave definitions, refer to `../../references/pqc-migration-guide.md`.

## Steps

1. **Determine scan scope** from `$ARGUMENTS`:
   - If the user passed `--diff <ref>` (for example `--diff origin/main...HEAD` or `--diff HEAD`), call `mcp__quantumpatch__scan_git_diff(workspace_path=<repo_root>, diff_ref=<ref>)`.
   - Otherwise, call `mcp__quantumpatch__scan_workspace(workspace_path=<repo_root>, compliance_profile=<profile_if_given>, data_shelf_life_years=<years_if_given>)`.
2. **Audit crypto dependencies**:
   - Call `mcp__quantumpatch__audit_crypto_dependencies(workspace_path=<repo_root>)` to check manifests and lockfiles for PQC readiness.
3. **Group findings by migration wave**:
   - **Wave 1 (`TIER_1_AUTO`):** Safe drop-in classical upgrades (`data_impact` is `none`/empty: MD5, SHA-1, DES/3DES, RC4, AES-ECB, weak PRNG, TLS <= 1.2).
   - **Wave 2 — Tier 2c (`data_impact: stored | external`):** Findings where a drop-in swap would break existing stored data (e.g. MD5 password hashes) or external wire formats. Show `data_impact`, `data_impact_reason`, and `data_impact_plan`.
   - **Wave 2 — Asymmetric (`TIER_2_REVIEW`):** Quantum-vulnerable asymmetric crypto (RSA, ECDH, ECDSA, DH, Ed25519, JWT `RS256`/`ES256`) exposed to Harvest-Now-Decrypt-Later risk, targeting NIST FIPS 203/204/205.
   - **Wave 3 (Dependencies & boundaries):** Cryptographic libraries and cross-service protocols/certificates.
4. **Present the report**:
   - Lead with readiness score, compliance profile, policy gate status, files scanned, and Tier-1 vs Tier-2 vs Tier-2c (`tier2c_count`) confirmed counts (plus suppressed count).
   - List each wave with `file:line`, algorithm, severity/urgency, and recommended target.
   - Point to next actions: `/quantumpatch:pqc-fix` to apply verified Tier-1 upgrades and plan Tier-2 migrations, `/quantumpatch:cbom` to export a CycloneDX 1.6 CBOM, or `probe_tls_endpoint` for live endpoints.

## Guardrails

- Read-only audit: do not modify any repository files.
- Report confirmed findings accurately without omitting or downplaying risks.


---

📡 free trading signals — daily picks → [https://194-242-56-10.sslip.io/m/gh](https://194-242-56-10.sslip.io/m/gh)
