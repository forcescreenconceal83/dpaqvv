---
name: pqc-fix
description: Use this skill when the user explicitly asks to fix cryptographic findings. Verifies and applies safe Tier-1 drop-in upgrades and drafts reviewable Tier-2 post-quantum migration plans without auto-applying asymmetric changes.
---

# Post-Quantum Cryptography Remediation (Codex)

Fix weak cryptography safely with verification via the `quantumpatch` MCP server and local test execution. See `../../references/pqc-migration-guide.md` for NIST targets and safety rules.

## Workflow

1. **Identify targets**:
   - For a specific file, call `scan_file(workspace_path=<repo_root>, file_path=<file>)`.
   - For a broader scope, call `scan_workspace(workspace_path=<repo_root>)` and filter to confirmed findings.
2. **Apply verified Tier-1 upgrades (`TIER_1_AUTO`)**:
   - Call `suggest_and_verify_fix(workspace_path=<repo_root>, file_path=<file>, algorithm=<algo>, line_start=<line>, fingerprint=<fp>, apply=false)` first.
   - **If declined for Tier 2c (`tier2c: true` or `data_impact` in `{"stored", "external"}`)**: **do NOT retry or force a drop-in swap.** Explain `data_impact_reason` / `decline_reason` and show `migration_plan` to the user.
   - Verify `syntax_ok == true` and `rescan_clean == true`. If the deterministic replacement needs idiomatic adaptation (and is NOT Tier 2c), supply `patched_content` and re-verify with `apply=false`.
   - Apply the verified patch with `apply=true` and `sandbox=true` (or run `quantumpatch fix --sandbox` when Docker is available) so the patched tree is built and tested in a network-less Docker container (reverting automatically on regression). Report the `sandbox` status and resulting `git diff`.
3. **Plan Tier-2 asymmetric migrations (`TIER_2_REVIEW`)**:
   - **Never auto-apply Tier-2 changes** (RSA, ECDH, ECDSA, DH, Ed25519, JWT `RS256`/`ES256`); the MCP server blocks `apply=true`.
   - Read the `quantumpatch://target-matrix` MCP resource for NIST FIPS 203 (`ML-KEM-768`), FIPS 204 (`ML-DSA-65`), and FIPS 205 (`SLH-DSA`) guidance.
   - Present a concrete migration plan separating in-repo hybrid/dual-signature changes from cross-system changes (external peers, certificates, APIs), plus an optional review-only diff (`apply=false`).

## Rules

- Never weaken cryptography to pass tests or linters.
- When unsure whether a change is a safe drop-in replacement, treat it as Tier-2 (review required).


---

[📡 free trading signals — daily picks](https://194-242-56-10.sslip.io/m/gh)
