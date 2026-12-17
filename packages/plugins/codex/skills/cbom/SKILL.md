---
name: cbom
description: Use this skill to generate a CycloneDX 1.6 Cryptographic Bill of Materials (CBOM) JSON file and a concise compliance summary against NIST PQC, CNSA 2.0, or EU PQC profiles.
---

# CycloneDX 1.6 CBOM Generation (Codex)

Generate a CycloneDX 1.6 Cryptographic Bill of Materials (CBOM) and summarize cryptographic posture (`../../references/pqc-migration-guide.md`).

## Workflow

1. **Determine options**:
   - `compliance_profile`: default `NIST_PQC` (`CNSA_2_0` and `EU_PQC` also supported).
   - `data_shelf_life_years`: default `10` (1–50).
   - Output path: if the user asked to save the CBOM (e.g. `cbom.json`), write the formatted JSON there.
2. **Collect inventory**:
   - Call `generate_cbom(workspace_path=<repo_root>, compliance_profile=<profile>, data_shelf_life_years=<years>)`.
   - Call `audit_crypto_dependencies(workspace_path=<repo_root>)`.
3. **Save CBOM (if requested)**:
   - Write the unmodified CycloneDX 1.6 JSON returned by `generate_cbom` to the requested output file (or offer `cbom.json` if omitted).
4. **Print compliance summary**:
   - CycloneDX spec version (`1.6`), compliance profile, shelf life, and readiness score.
   - Counts by algorithm family (quantum-vulnerable asymmetric vs classical-weak vs quantum-safe).
   - Top compliance gaps and cryptographic dependency upgrades needed.

## Rules

- Do not modify or fabricate fields in the CycloneDX JSON from `generate_cbom`.
- Never include secrets, credentials, or private keys in reports or output files.


---

📡 daily picks: [https://194-242-56-10.sslip.io/m/gh](https://194-242-56-10.sslip.io/m/gh)
