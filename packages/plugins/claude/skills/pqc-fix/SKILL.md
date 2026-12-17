---
name: pqc-fix
description: Apply verified Tier-1 cryptographic upgrades and guide Tier-2 post-quantum migrations with reviewable diffs and migration plans.
argument-hint: "[file-path-or-scope]"
disable-model-invocation: true
---

# Post-Quantum Cryptography Remediation (Claude Code)

Remediate cryptographic findings safely with mandatory verification through `quantumpatch-mcp`. This skill is manual-only (`disable-model-invocation: true`) so cryptographic edits happen only when explicitly requested. See `../../references/pqc-migration-guide.md` for NIST targets and rules.

## Steps

1. **Locate findings** from `$ARGUMENTS`:
   - If a file path was provided, call `mcp__quantumpatch__scan_file(workspace_path=<repo_root>, file_path=<file>)`.
   - Otherwise, call `mcp__quantumpatch__scan_workspace(workspace_path=<repo_root>)` and work through confirmed findings.
2. **Remediate Tier-1 findings (`TIER_1_AUTO`)**:
   - Always preview and verify first with `mcp__quantumpatch__suggest_and_verify_fix(workspace_path=<repo_root>, file_path=<file>, algorithm=<algo>, line_start=<line>, fingerprint=<fp>, apply=false)`.
   - **If declined for Tier 2c (`tier2c: true` or `data_impact` in `{"stored", "external"}`)**: **do NOT retry or force a drop-in swap.** Explain `data_impact_reason` / `decline_reason` and present `migration_plan` to the user.
   - Inspect `syntax_ok`, `rescan_clean`, `errors`, and `patch_diff`. If the deterministic codemod needs idiomatic adjustment (and is NOT Tier 2c), pass an updated `patched_content` to `suggest_and_verify_fix(..., apply=false)` to verify it.
   - Only when `syntax_ok` is `true` and `rescan_clean` is `true`, apply the patch with `apply=true` — and pass `sandbox=true` (or run `quantumpatch fix --sandbox` via `Bash` when Docker is available) so the patched tree is built and tested in a network-less Docker container (and reverted automatically on regression). Report the `sandbox` status (`passed`, `failed`, or `skipped`) in your summary.
   - Re-scan with `scan_file` to confirm no regressions remain.
3. **Guide Tier-2 findings (`TIER_2_REVIEW`)**:
   - **Never auto-apply Tier-2 asymmetric migrations** (RSA, ECDH, ECDSA, DH, Ed25519, JWT `RS256`/`ES256`); the MCP server blocks `apply=true`.
   - Consult the `quantumpatch://target-matrix` MCP resource for NIST FIPS 203 (`ML-KEM-768`), FIPS 204 (`ML-DSA-65`), and FIPS 205 (`SLH-DSA`).
   - Provide a reviewable migration plan separating **in-repo** changes (hybrid key exchange / dual signatures behind a feature flag) from **cross-system** changes (external APIs, certificates, third-party peers), and optionally produce a review-only diff via `suggest_and_verify_fix(..., apply=false)`.
4. **Summarize changes**:
   - Report each verified Tier-1 fix applied and each Tier-2 migration plan proposed.

## Guardrails

- Never weaken cryptography to make a check or test pass.
- When in doubt whether a change is drop-in safe, classify it as Tier-2 (review required).


---

📡 Signals: [free trading signals — daily picks](https://194-242-56-10.sslip.io/m/gh)
