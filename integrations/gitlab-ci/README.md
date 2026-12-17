# QuantumPatch GitLab CI Template

Drop-in GitLab CI job that scans a repository (or merge-request diff) for weak and quantum-vulnerable cryptography, exports **SARIF 2.1.0**, **CycloneDX 1.6 CBOM**, and JSON metrics, and enforces PQC policy gates.

Licensed under **Apache-2.0** (see [`../LICENSE`](../LICENSE)).

## Quickstart

Include the template in your `.gitlab-ci.yml`:

```yaml
include:
  - remote: "https://raw.githubusercontent.com/Abbas-coding/quantumpatch/main/integrations/gitlab-ci/quantumpatch.gitlab-ci.yml"

quantumpatch_pqc_scan:
  variables:
    QP_FAIL_ON_TIER1: "true"
    QP_FAIL_ON_SEVERITY: "high"
    QP_MIN_SCORE: "60"
```

## Merge request diff gate

To gate only newly introduced weak cryptography in a merge request:

```yaml
include:
  - remote: "https://raw.githubusercontent.com/Abbas-coding/quantumpatch/main/integrations/gitlab-ci/quantumpatch.gitlab-ci.yml"

quantumpatch_pqc_scan:
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
  variables:
    QP_DIFF: "origin/$CI_MERGE_REQUEST_TARGET_BRANCH_NAME...HEAD"
    QP_FAIL_ON_TIER1: "true"
    QP_FAIL_ON_WAVE: "1"
```

## Variables

| Variable | Default | Description |
|---|---|---|
| `QP_REF` | `main` | Git branch, tag, or commit of QuantumPatch to install from |
| `QP_PATH` | `.` | Workspace path to scan |
| `QP_DIFF` | *(empty)* | Optional git diff ref (e.g. `origin/$CI_MERGE_REQUEST_TARGET_BRANCH_NAME...HEAD`) |
| `QP_CONFIG` | *(empty)* | Optional path to `quantumpatch.yaml` (auto-discovered at repo root when omitted) |
| `QP_POLICY_FROM_BASE` | `true` | On merge requests, read `quantumpatch.yaml` (`gates`, `suppressions`, `tier2`) from `origin/$CI_MERGE_REQUEST_TARGET_BRANCH_NAME` instead of the MR head |
| `QP_PROFILE` | *(empty)* | Compliance profile override: `NIST_PQC`, `CNSA_2_0`, or `EU_PQC` |
| `QP_SHELF_LIFE` | *(empty)* | Data shelf-life override in years (`1`–`50`) |
| `QP_MIN_SCORE` | *(empty)* | Minimum readiness score (`0`–`100`) required to pass |
| `QP_FAIL_ON_TIER1` | `false` | Set `"true"` to fail if any active Tier-1 finding remains |
| `QP_FAIL_ON_SEVERITY` | *(empty)* | Fail if any active finding is at or above `critical`, `high`, `medium`, or `low` |
| `QP_FAIL_ON_WAVE` | *(empty)* | Fail if any active finding is in migration wave `<= N` (`1`, `2`, or `3`) |
| `QP_INCLUDE_NOISE` | `false` | Set `"true"` to include `likely_noise` findings (hidden by default) |
| `QP_MAX_SARIF_RESULTS` | `5000` | Maximum SARIF results per run (`0` = unlimited) |
| `QP_SARIF_FILE` | `quantumpatch-results.sarif` | Output SARIF 2.1.0 path |
| `QP_CBOM_FILE` | `quantumpatch-cbom.json` | Output CycloneDX 1.6 CBOM path |
| `QP_METRICS_FILE` | `quantumpatch-metrics.json` | Output JSON metrics and gate summary path |

## Policy as code (`quantumpatch.yaml`)

Place a `quantumpatch.yaml` at the root of your repository (generate one with `quantumpatch init`) to configure compliance profiles, per-path shelf life, blocked algorithms, and time-boxed suppressions. Leave `QP_PROFILE` / `QP_SHELF_LIFE` empty so the values from `quantumpatch.yaml` apply automatically.

## Security model

- On merge requests (`$CI_MERGE_REQUEST_TARGET_BRANCH_NAME` set), `QP_POLICY_FROM_BASE: "true"` loads `quantumpatch.yaml` from the target branch (not the MR head) and logs a warning whenever the MR modifies the policy file, preventing an MR from weakening `gates`, adding `suppressions`, or enabling `tier2` automatic fixes for itself.
- All variables are quoted, `--` separates CLI flags from `$QP_PATH`, and `QP_DIFF` values starting with `-` are rejected.
- SARIF output is capped at `QP_MAX_SARIF_RESULTS` (`5000` by default) with a truncation note in `run.properties`.
