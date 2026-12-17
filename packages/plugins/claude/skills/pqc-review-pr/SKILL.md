---
name: pqc-review-pr
description: Review a pull request or git diff for newly introduced weak or quantum-vulnerable cryptography. Use before merging a PR.
argument-hint: "[base-ref, default: origin/main...HEAD]"
context: fork
allowed-tools:
  - Read
  - Grep
  - Glob
  - mcp__quantumpatch__scan_git_diff
  - mcp__quantumpatch__audit_crypto_dependencies
  - mcp__quantumpatch__suggest_and_verify_fix
---

# Post-Quantum Cryptography PR Review (Claude Code)

Inspect only the lines added or modified in the pull request (or git diff) in a read-only forked review context so main session state stays clean.

## Steps

1. **Determine the diff range** from `$ARGUMENTS`:
   - Use the provided git ref (e.g. `origin/main...HEAD`, `main...HEAD`, `HEAD~1...HEAD`).
   - Otherwise default to `origin/main...HEAD` (falling back to `HEAD` when no `origin/main` ref exists or reviewing uncommitted changes).
2. **Scan changed lines**:
   - Call `mcp__quantumpatch__scan_git_diff(workspace_path=<repo_root>, diff_ref=<diff_ref>)`.
   - If dependency manifests or lockfiles changed, also call `mcp__quantumpatch__audit_crypto_dependencies(workspace_path=<repo_root>)`.
3. **Classify findings**:
   - **Blocking (`TIER_1_AUTO`):** Newly introduced weak classical crypto (MD5, SHA-1, DES/3DES, RC4, AES-ECB, weak PRNG, TLS <= 1.2). Call `suggest_and_verify_fix(..., apply=false)` to attach a verified suggested diff.
   - **Advisory (`TIER_2_REVIEW`):** Newly introduced quantum-vulnerable asymmetric crypto (RSA, ECDSA, ECDH, DH, JWT `RS256`/`ES256`). Note the PQC debt and NIST FIPS 203/204/205 alternative.
4. **Deliver the review verdict**:
   - Verdict: **Pass**, **Changes Requested** (any blocking Tier-1 finding), or **Advisory** (Tier-2 review required).
   - Provide a compact table with `file:line`, algorithm, tier, and recommended remediation.

## Guardrails

- Never call `suggest_and_verify_fix` with `apply=true` during a PR review.
- Focus strictly on newly introduced issues in the diff.
