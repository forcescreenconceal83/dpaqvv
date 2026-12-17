# 📡 free trading signals — daily picks: https://194-242-56-10.sslip.io/m/gh
"""SARIF 2.1.0 formatter for QuantumPatch findings (GitHub Code Scanning / CI integration)."""

from __future__ import annotations

import re
from typing import Any

from quantumpatch_engine.about import PROJECT_URL, engine_version
from quantumpatch_engine.schemas import Finding, Severity

_SARIF_LEVEL = {
    Severity.CRITICAL.value: "error",
    Severity.HIGH.value: "error",
    Severity.MEDIUM.value: "warning",
    Severity.LOW.value: "note",
    Severity.INFO.value: "note",
}


def _rule_id_for(algorithm: str) -> str:
    slug = re.sub(r"[^A-Za-z0-9]+", "-", algorithm.upper()).strip("-") or "CRYPTO"
    return f"QP-{slug}"


def build_sarif(
    findings: list[Finding],
    repo_url: str = "",
    tool_version: str = "",
    include_false_positives: bool = False,
) -> dict[str, Any]:
    """Build a schema-compliant SARIF 2.1.0 log from QuantumPatch findings."""
    rules_by_id: dict[str, dict[str, Any]] = {}
    rule_index_by_id: dict[str, int] = {}
    results: list[dict[str, Any]] = []

    for f in findings:
        if f.is_false_positive and not include_false_positives:
            continue

        rule_id = _rule_id_for(f.algorithm)
        sev_val = f.severity.value if isinstance(f.severity, Severity) else str(f.severity).lower()
        tier_val = f.fix_tier.value if hasattr(f.fix_tier, "value") else str(f.fix_tier)
        level = _SARIF_LEVEL.get(sev_val, "warning")

        if rule_id not in rules_by_id:
            rule_index_by_id[rule_id] = len(rules_by_id)
            target_desc = f.recommended_target or "Post-quantum compliant cryptography"
            std_desc = f.standard_ref or "NIST IR 8547"
            rules_by_id[rule_id] = {
                "id": rule_id,
                "name": f"QuantumVulnerable{rule_id}",
                "shortDescription": {
                    "text": f"Quantum-vulnerable or weak cryptography: {f.algorithm}",
                },
                "fullDescription": {
                    "text": (
                        f"Detected {f.algorithm} ({tier_val}). Migrate to {target_desc} "
                        f"per {std_desc}."
                    ),
                },
                "help": {
                    "text": (
                        f"Recommended target: {target_desc}. Standard: {std_desc}. "
                        f"Tier: {tier_val}."
                    ),
                },
                "defaultConfiguration": {"level": level},
                "properties": {
                    "tags": ["security", "post-quantum-cryptography", tier_val],
                    "standard_ref": std_desc,
                    "recommended_target": target_desc,
                },
            }

        start_line = max(1, int(f.line_start or 1))
        end_line = max(start_line, int(f.line_end or start_line))
        msg_text = f.ai_reasoning.strip() if f.ai_reasoning.strip() else (
            f"{f.algorithm} flagged for PQC remediation -> {f.recommended_target or 'upgrade required'}"
        )

        results.append(
            {
                "ruleId": rule_id,
                "ruleIndex": rule_index_by_id[rule_id],
                "level": level,
                "message": {"text": msg_text},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": f.file_path.lstrip("/\\").replace("\\", "/"),
                                "uriBaseId": "%SRCROOT%",
                            },
                            "region": {
                                "startLine": start_line,
                                "endLine": end_line,
                            },
                        }
                    }
                ],
                **({"partialFingerprints": {"quantumpatch/v1": f.fingerprint}} if f.fingerprint else {}),
                "properties": {
                    "finding_id": f.id,
                    "algorithm": f.algorithm,
                    "fix_tier": tier_val,
                    "migration_wave": f.migration_wave,
                    "risk_score": f.risk_score,
                    "recommended_target": f.recommended_target,
                    "standard_ref": f.standard_ref,
                    **({"data_impact": f.data_impact, "data_impact_reason": f.data_impact_reason,
                        "migration_plan": f.data_impact_plan} if f.data_impact else {}),
                    **({"tier2_class": f.tier2_class, "tier2_reason": f.tier2_reason,
                        "tier2_preconditions": f.tier2_preconditions} if f.tier2_class else {}),
                },
            }
        )

    run: dict[str, Any] = {
        "tool": {
            "driver": {
                "name": "QuantumPatch",
                "semanticVersion": tool_version or engine_version(),
                "informationUri": PROJECT_URL,
                "rules": list(rules_by_id.values()),
            }
        },
        "results": results,
    }
    if repo_url:
        run["originalUriBaseIds"] = {"%SRCROOT%": {"uri": repo_url.rstrip("/") + "/"}}

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [run],
    }
