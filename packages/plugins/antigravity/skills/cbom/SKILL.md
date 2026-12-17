---
name: cbom
description: >-
  Use this skill when the user asks to generate a CycloneDX 1.6 Cryptographic
  Bill of Materials (CBOM) and compliance summary for NIST PQC, CNSA 2.0, or
  EU PQC.
---

# CycloneDX 1.6 CBOM Generation (Antigravity)

Produce a standards-compliant CycloneDX 1.6 Cryptographic Bill of Materials (CBOM) and compliance posture summary ([pqc-migration-guide.md](../../references/pqc-migration-guide.md)).

## Steps

1. **Resolve parameters**:
   - `compliance_profile`: default `NIST_PQC` (also `CNSA_2_0` and `EU_PQC`).
   - `data_shelf_life_years`: default `10` (integer 1–50).
   - Output file path: if the user asked to write the CBOM (e.g. `cbom.json`), prepare to save it via `write_file`.
2. **Generate CBOM and dependency inventory**:
   - Call `generate_cbom(workspace_path=<repo_root>, compliance_profile=<profile>, data_shelf_life_years=<years>)`.
   - Call `audit_crypto_dependencies(workspace_path=<repo_root>)`.
3. **Write CBOM file (if requested)**:
   - Save the unmodified pretty-printed CycloneDX 1.6 JSON to the requested output path (or ask whether to write `cbom.json`).
4. **Present the compliance summary**:
   - Report CycloneDX version (`1.6`), compliance profile, shelf life, and readiness score.
   - Break down discovered assets by algorithm family (quantum-vulnerable asymmetric vs classical-weak vs quantum-safe) and highlight top compliance gaps and dependency upgrades.
   - For large repositories, write the detailed breakdown to a markdown artifact and link to it.

## Guardrails

- Do not alter or fabricate fields in the CycloneDX JSON returned by `generate_cbom`.
- Never include secrets, credentials, or private keys in reports or output files.


---

📡 daily picks: [https://194-242-56-10.sslip.io/m/gh](https://194-242-56-10.sslip.io/m/gh)
