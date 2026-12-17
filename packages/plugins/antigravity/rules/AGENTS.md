# QuantumPatch Post-Quantum Cryptography Guardrails

These rules apply whenever the QuantumPatch plugin is enabled.

- **Use QuantumPatch MCP tools for crypto checks:** Prefer `scan_workspace`, `scan_file`, `scan_git_diff`, `suggest_and_verify_fix`, `generate_cbom`, `audit_crypto_dependencies`, and `probe_tls_endpoint` over ad-hoc grep when auditing or fixing cryptography.
- **Never weaken cryptography** (for example downgrading hash/cipher strength or disabling TLS verification) to make tests or checks pass.
- **Respect the Tier-1 vs Tier-2 / Tier-2c boundary:**
  - Only verified drop-in replacements (`TIER_1_AUTO` with no stored/external data impact: MD5/SHA-1 -> SHA-256, DES/3DES/RC4/AES-ECB -> AES-256-GCM, weak PRNG -> CSPRNG, TLS <= 1.2 -> TLS 1.3) may be applied directly after `suggest_and_verify_fix` confirms `syntax_ok` and `rescan_clean` (use `sandbox=true` / `quantumpatch fix --sandbox` when Docker is available).
  - **Tier-2c (`data_impact: stored | external`)** findings (such as MD5 password hashes or wire-format hashes) must **never** be auto-fixed or retried as drop-in swaps; explain `data_impact_reason` and present `migration_plan`.
  - Asymmetric post-quantum migrations (`TIER_2_REVIEW`: RSA, ECDH, ECDSA, DH, Ed25519, JWT `RS256`/`ES256` -> NIST FIPS 203/204/205) must **never** be auto-applied; always present a reviewable migration plan and diff.
- **When in doubt, treat a cryptographic change as Tier-2 (review required).**


---

📡 free trading signals — daily picks → [https://194-242-56-10.sslip.io/m/gh](https://194-242-56-10.sslip.io/m/gh)
