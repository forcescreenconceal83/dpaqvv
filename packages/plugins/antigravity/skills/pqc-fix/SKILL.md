---
name: pqc-fix
description: >-
  Use this skill when the user asks to remediate cryptographic vulnerabilities
  by applying verified Tier-1 drop-in upgrades and planning Tier-2 post-quantum
  migrations.
---

# Post-Quantum Cryptography Remediation (Antigravity)

Remediate weak cryptography safely by verifying every change through `quantumpatch-mcp`. Refer to [pqc-migration-guide.md](../../references/pqc-migration-guide.md) for NIST targets and Tier-1/Tier-2 boundaries.

## Steps

1. **Locate confirmed findings**:
   - If the user named a file, call `scan_file(workspace_path=<repo_root>, file_path=<file>)`.
   - Otherwise, call `scan_workspace(workspace_path=<repo_root>)` and filter to confirmed findings. For multi-file remediations, track progress with a clear step list.
2. **Verify and apply Tier-1 upgrades (`TIER_1_AUTO`)**:
   - Preview first with `suggest_and_verify_fix(workspace_path=<repo_root>, file_path=<file>, algorithm=<algo>, line_start=<line>, fingerprint=<fp>, apply=false)`.
   - **If declined for Tier 2c (`tier2c: true` or `data_impact` in `{"stored", "external"}`)**: **do NOT retry or force a drop-in swap.** Explain `data_impact_reason` / `decline_reason` and present `migration_plan` to the user.
   - Confirm `syntax_ok` is `true` and `rescan_clean` is `true`. If needed (and NOT Tier 2c), draft an idiomatic `patched_content` and re-verify with `apply=false`.
   - Apply verified patches with `apply=true` and `sandbox=true` (or run `quantumpatch fix --sandbox` when Docker is available) so the patched tree is built and tested in a network-less Docker container and reverted on regression. Report the `sandbox` status and re-run `scan_file`.
3. **Plan Tier-2 asymmetric migrations (`TIER_2_REVIEW`)**:
   - **Never auto-apply Tier-2 changes** (RSA, ECDH, ECDSA, DH, Ed25519, JWT `RS256`/`ES256`); the MCP server blocks `apply=true`.
   - Use the `quantumpatch://target-matrix` resource for NIST FIPS 203 (`ML-KEM-768`), FIPS 204 (`ML-DSA-65`), and FIPS 205 (`SLH-DSA`).
   - Draft a reviewable migration plan (as an artifact when spanning multiple files or services) separating **in-repo** hybrid/dual-signature steps from **cross-system** changes, plus review-only diffs (`apply=false`).
4. **Summarize results**:
   - List applied Tier-1 upgrades with clickable `file://` links and verification status, plus proposed Tier-2 migration plans.

## Guardrails

- Never weaken cryptography to pass tests or checks.
- When uncertain whether a change is drop-in safe, classify it as Tier-2 (review required).
