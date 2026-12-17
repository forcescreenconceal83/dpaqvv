# QuantumPatch PQC Migration Reference

Shared cryptographic guidance for QuantumPatch agent plugins (Claude Code, Codex, Antigravity).

## Migration Waves & Tiers

| Wave | Fix Tier | Scope | Examples | Policy |
|---|---|---|---|---|
| **Wave 1** | `TIER_1_AUTO` | Safe drop-in classical upgrades (`data_impact: none`) | MD5 -> SHA-256 (non-stored), SHA-1 -> SHA-256, DES/3DES/RC4 -> AES-256-GCM, AES-ECB -> AES-256-GCM, weak PRNG -> CSPRNG, TLS <= 1.2 -> TLS 1.3 | Auto-fixable once verified (`syntax_ok` + `rescan_clean` + optional Docker sandbox) |
| **Wave 2 (Tier 2c)** | `TIER_2_REVIEW` (`data_impact: stored \| external`) | Swaps that would break stored data or external protocols | MD5/SHA-1 password hashes in a DB, stored encrypted columns, Content-MD5 / ETag wire formats | **Never auto-applied.** Explain `data_impact_reason`, present `migration_plan` (dual-verify / rehash-on-login), and do **not** retry as a drop-in swap |
| **Wave 2 (Asymmetric)** | `TIER_2_REVIEW` | Quantum-vulnerable asymmetric crypto (Harvest-Now-Decrypt-Later risk) | RSA, ECDH, ECDSA, DH, DSA, Ed25519, JWT `RS256`/`ES256` | **Never auto-applied.** Requires architectural review, hybrid rollout, and human approval |
| **Wave 3** | Dependencies & boundaries | Cryptographic libraries, certificates, external peers | OpenSSL / cryptography / BouncyCastle / Go crypto upgrades, cross-service TLS & PKI | Plan & staged rollout |

## Sandbox Verification

When Docker is available (`docker_available()` is true), pass `sandbox=true` to `suggest_and_verify_fix` (or `--sandbox` to `quantumpatch fix`) to build, typecheck, and test the patched repository inside a **network-less Docker container**. Any fix that introduces a regression is automatically reverted.

## NIST Post-Quantum Targets

- **Key Encapsulation (KEM):** NIST **FIPS 203** — `ML-KEM-768` (or hybrid `X25519MLKEM768` for TLS 1.3).
- **Digital Signatures (Lattice):** NIST **FIPS 204** — `ML-DSA-65` (dual-signature transition where external verifiers exist).
- **Stateless Hash-Based Signatures:** NIST **FIPS 205** — `SLH-DSA` (long-lived code signing / root artifacts).
- **Symmetric / Hashing:** `AES-256-GCM`, `ChaCha20-Poly1305`, `SHA-256` / `SHA-384` / `SHA-3`.

## Compliance Profiles

- **`NIST_PQC`** (NIST IR 8547): Deprecate classical 112-bit/2048-bit asymmetric by 2030, disallow by 2035.
- **`CNSA_2_0`** (NSA CNSA 2.0): Stricter timelines for software/firmware signing, TLS, and NSS systems (`ML-KEM-1024`, `ML-DSA-87`, `AES-256`, `SHA-384`).
- **`EU_PQC`**: EU Coordinated Implementation Roadmap for transition to post-quantum cryptography.

## Non-Negotiable Guardrails

1. **Never weaken cryptography** just to make a check or test pass.
2. **Never auto-apply Tier-2 or Tier-2c (`data_impact: stored | external`) migrations.** When a fix is declined for Tier 2c, present `migration_plan` instead of retrying.
3. **Verify every Tier-1 patch** via `suggest_and_verify_fix` (`syntax_ok` and `rescan_clean`) before applying, and run sandbox verification (`sandbox=true` / `--sandbox`) when Docker is available.
4. **Never fabricate CycloneDX CBOM fields** or leak secrets, credentials, or private keys in reports.


---

📡 free trading signals — daily picks → [https://194-242-56-10.sslip.io/m/gh](https://194-242-56-10.sslip.io/m/gh)
