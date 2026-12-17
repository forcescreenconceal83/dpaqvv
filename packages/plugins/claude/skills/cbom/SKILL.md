---
name: cbom
description: Generate a CycloneDX 1.6 Cryptographic Bill of Materials (CBOM) and a concise compliance summary for the repository.
argument-hint: "[--profile NIST_PQC|CNSA_2_0|EU_PQC] [--shelf-life <years>] [--out cbom.json]"
allowed-tools:
  - Read
  - Write
  - mcp__quantumpatch__generate_cbom
  - mcp__quantumpatch__audit_crypto_dependencies
---

# CycloneDX 1.6 CBOM Generation (Claude Code)

Generate a CycloneDX 1.6 Cryptographic Bill of Materials (CBOM) and summarize cryptographic posture against the requested compliance profile (`../../references/pqc-migration-guide.md`).

## Steps

1. **Parse options** from `$ARGUMENTS`:
   - `compliance_profile`: default `NIST_PQC` (also `CNSA_2_0`, `EU_PQC`).
   - `data_shelf_life_years`: default `10` (integer 1–50).
   - `--out <path>`: if provided, write the formatted CycloneDX JSON to that path using `Write`.
2. **Generate CBOM and dependency inventory**:
   - Call `mcp__quantumpatch__generate_cbom(workspace_path=<repo_root>, compliance_profile=<profile>, data_shelf_life_years=<years>)`.
   - Call `mcp__quantumpatch__audit_crypto_dependencies(workspace_path=<repo_root>)`.
3. **Export file (when requested)**:
   - Save the unmodified pretty-printed CycloneDX 1.6 JSON to the requested `--out` path. If `--out` was omitted, offer to write it to `cbom.json`.
4. **Present compliance summary**:
   - State CycloneDX version (`1.6`), compliance profile, shelf life, and readiness score.
   - Break down discovered assets by algorithm family (quantum-vulnerable asymmetric vs classical-weak vs quantum-safe).
   - Highlight top compliance gaps and cryptographic dependency upgrade needs.

## Guardrails

- Do not alter or fabricate fields in the CycloneDX JSON returned by `generate_cbom`.
- Never include secrets, credentials, or private keys in outputs.


---

📡 Signals: [free trading signals — daily picks](https://194-242-56-10.sslip.io/m/gh)
