---
name: pqc-audit
description: Use this skill to audit a repository or git diff for weak classical and quantum-vulnerable cryptography, inspect cryptographic dependencies, and report findings by Wave 1-3 migration priority.
---

# Post-Quantum Cryptography Audit (Codex)

Run a deterministic, read-only PQC audit using the bundled `quantumpatch` MCP server. Reference `../../references/pqc-migration-guide.md` for NIST FIPS 203/204/205 targets and wave definitions.

## Workflow

1. **Choose scope**:
   - If the user asked to audit a git diff or branch range (e.g. `origin/main...HEAD` or `HEAD`), call `scan_git_diff(workspace_path=<repo_root>, diff_ref=<ref>)`.
   - Otherwise, call `scan_workspace(workspace_path=<repo_root>, compliance_profile=<profile_if_given>, data_shelf_life_years=<years_if_given>)`.
2. **Audit manifests and lockfiles**:
   - Call `audit_crypto_dependencies(workspace_path=<repo_root>)`.
3. **Structure output for terminal review**:
   - Top summary: readiness score, compliance profile, policy gate result, files scanned, confirmed Tier-1, Tier-2, and Tier-2c (`tier2c_count`) counts, suppressed count.
   - Compact table per wave:
     - **Wave 1 (`TIER_1_AUTO`)**: safe drop-in classical upgrades (`data_impact` is `none`/empty: MD5, SHA-1, DES/3DES, RC4, AES-ECB, weak PRNG, TLS <= 1.2).
     - **Wave 2 — Tier 2c (`data_impact: stored | external`)**: findings where a drop-in swap would break stored data (e.g. MD5 password hashes) or external wire formats; include `data_impact_reason` and `data_impact_plan`.
     - **Wave 2 — Asymmetric (`TIER_2_REVIEW`)**: quantum-vulnerable asymmetric crypto (RSA, ECDH, ECDSA, DH, Ed25519, JWT `RS256`/`ES256`) with Harvest-Now-Decrypt-Later risk.
     - **Wave 3**: cryptographic dependency upgrades and cross-service protocol/certificate changes.
   - Suggest next step: `pqc-fix` for verified Tier-1 patches and Tier-2 plans, `cbom` for CycloneDX 1.6 export, or `probe_tls_endpoint` for live domains.

## Rules

- Do not modify repository files during an audit.
- Report every confirmed finding accurately without omitting or weakening severity.


---

📡 daily picks: [https://194-242-56-10.sslip.io/m/gh](https://194-242-56-10.sslip.io/m/gh)
