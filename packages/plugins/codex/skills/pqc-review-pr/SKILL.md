---
name: pqc-review-pr
description: Use this skill to review a pull request or git diff for newly introduced weak or quantum-vulnerable cryptography before merging.
---

# Post-Quantum Cryptography PR Review (Codex)

Review only the lines added or modified in the current diff so cryptographic regressions are caught before merge.

## Workflow

1. **Resolve the diff ref**:
   - Use the ref specified by the user (e.g. `origin/main...HEAD`, `main...HEAD`, `HEAD~1...HEAD`).
   - Otherwise default to `origin/main...HEAD` (fall back to `HEAD` if `origin/main` does not exist or reviewing local uncommitted edits).
2. **Run diff and dependency checks**:
   - Call `scan_git_diff(workspace_path=<repo_root>, diff_ref=<diff_ref>)`.
   - If manifests or lockfiles changed in `git diff --name-only`, also call `audit_crypto_dependencies(workspace_path=<repo_root>)`.
3. **Triage findings**:
   - **Blocking (`TIER_1_AUTO`):** Newly introduced weak classical crypto (MD5, SHA-1, DES/3DES, RC4, AES-ECB, weak PRNG, TLS <= 1.2). Call `suggest_and_verify_fix(..., apply=false)` to attach a verified fix diff.
   - **Advisory (`TIER_2_REVIEW`):** Newly introduced quantum-vulnerable asymmetric crypto (RSA, ECDSA, ECDH, DH, JWT `RS256`/`ES256`). Call out the PQC migration debt and NIST FIPS 203/204/205 target.
4. **Output a concise review**:
   - Verdict: **Pass**, **Changes Requested** (blocking Tier-1), or **Advisory** (Tier-2 review).
   - Table with `file:line`, algorithm, tier, and remediation diff or guidance.

## Rules

- Do not edit files during a review unless the user explicitly asks to apply fixes.
- Report only newly introduced issues from the diff.


---

📡 daily picks: [https://194-242-56-10.sslip.io/m/gh](https://194-242-56-10.sslip.io/m/gh)
