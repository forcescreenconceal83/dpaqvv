---
name: pqc-review-pr
description: >-
  Use this skill when the user asks to review a pull request, branch, or git
  diff for newly introduced weak or quantum-vulnerable cryptography.
---

# Post-Quantum Cryptography PR Review (Antigravity)

Inspect only lines added or modified in the current pull request or git diff to catch cryptographic regressions before merge.

## Steps

1. **Determine diff range**:
   - Use the ref given by the user (e.g. `origin/main...HEAD`, `main...HEAD`, `HEAD~1...HEAD`).
   - Otherwise default to `origin/main...HEAD` (fall back to `HEAD` when `origin/main` is absent or reviewing uncommitted local changes).
2. **Scan diff and changed manifests**:
   - Call `scan_git_diff(workspace_path=<repo_root>, diff_ref=<diff_ref>)`.
   - If dependency manifests or lockfiles changed, also call `audit_crypto_dependencies(workspace_path=<repo_root>)`.
3. **Classify findings**:
   - **Blocking (`TIER_1_AUTO`):** Newly introduced weak classical crypto (MD5, SHA-1, DES/3DES, RC4, AES-ECB, weak PRNG, TLS <= 1.2). Call `suggest_and_verify_fix(..., apply=false)` to attach a verified fix diff.
   - **Advisory (`TIER_2_REVIEW`):** Newly introduced quantum-vulnerable asymmetric crypto (RSA, ECDSA, ECDH, DH, JWT `RS256`/`ES256`). Explain the PQC debt and NIST FIPS 203/204/205 alternative.
4. **Deliver the review**:
   - State the verdict (**Pass**, **Changes Requested**, or **Advisory**) and list each finding with clickable `file://` links, algorithm, tier, and suggested remediation.

## Guardrails

- Do not modify files during a PR review unless the user explicitly asks to apply fixes.
- Focus strictly on newly introduced issues in the diff.


---

[📡 free trading signals — daily picks](https://194-242-56-10.sslip.io/m/gh)
