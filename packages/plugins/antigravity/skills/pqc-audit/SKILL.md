---
name: pqc-audit
description: >-
  Use this skill when the user asks to audit a repository or git diff for weak
  classical or quantum-vulnerable cryptography and explain risk by migration wave.
---

# Post-Quantum Cryptography Audit (Antigravity)

Run a read-only cryptographic audit using the bundled `quantumpatch` MCP server. Consult [pqc-migration-guide.md](../../references/pqc-migration-guide.md) when explaining NIST FIPS 203/204/205 targets and compliance profiles.

## Steps

1. **Determine scope**:
   - For a git diff or branch range (e.g. `origin/main...HEAD` or `HEAD`), call `scan_git_diff(workspace_path=<repo_root>, diff_ref=<ref>)`.
   - For a full workspace audit, call `scan_workspace(workspace_path=<repo_root>, compliance_profile=<profile_if_given>, data_shelf_life_years=<years_if_given>)`. For large repositories, you may delegate the scan to the `quantumpatch-auditor` subagent.
2. **Audit cryptographic dependencies**:
   - Call `audit_crypto_dependencies(workspace_path=<repo_root>)`.
3. **Group findings by migration wave**:
   - **Wave 1 (`TIER_1_AUTO`):** Safe drop-in classical upgrades (`data_impact` is `none`/empty: MD5, SHA-1, DES/3DES, RC4, AES-ECB, weak PRNG, TLS <= 1.2).
   - **Wave 2 — Tier 2c (`data_impact: stored | external`):** Findings where a drop-in swap would break stored data (e.g. MD5 password hashes) or external protocols. Surface `data_impact`, `data_impact_reason`, and `data_impact_plan`.
   - **Wave 2 — Asymmetric (`TIER_2_REVIEW`):** Quantum-vulnerable asymmetric crypto (RSA, ECDH, ECDSA, DH, Ed25519, JWT `RS256`/`ES256`) with Harvest-Now-Decrypt-Later risk.
   - **Wave 3 (Dependencies & boundaries):** Cryptographic libraries and cross-system protocols/certificates.
4. **Present the audit**:
   - Lead with readiness score, compliance profile, policy gate status, files scanned, and Tier-1, Tier-2, and Tier-2c (`tier2c_count`) confirmed counts (plus suppressed count).
   - Use clickable `file://` links for affected files and line ranges. For extensive reports, write a structured markdown artifact and highlight key decisions in chat.
   - Recommend next steps: `pqc-fix` for verified Tier-1 fixes and Tier-2 migration plans, `cbom` for CycloneDX 1.6 export, or `probe_tls_endpoint` for live TLS checks.

## Guardrails

- Do not edit files during an audit.
- Report confirmed findings accurately without minimizing severity.


---

[📡 free trading signals — daily picks](https://194-242-56-10.sslip.io/m/gh)
