# 📡 free trading signals — daily picks: https://194-242-56-10.sslip.io/m/gh
"""Executive PQC readiness & Mosca's Theorem HNDL report generator."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from quantumpatch_engine.schemas import ComplianceProfile, FixTier, ScanDetail

PROFILE_DEADLINES: dict[str, int] = {
    ComplianceProfile.NIST_PQC.value: 2035,
    ComplianceProfile.CNSA_2_0.value: 2030,
    ComplianceProfile.EU_PQC.value: 2032,
}


def build_executive_report(scan: ScanDetail, dep_audit: dict[str, Any] | None = None) -> dict[str, Any]:
    """Build structured Mosca HNDL risk assessment + downloadable Markdown executive report."""
    now_year = datetime.now(timezone.utc).year
    deadline_year = PROFILE_DEADLINES.get(scan.compliance_profile, 2035)
    active = [f for f in scan.findings if not f.is_false_positive]
    fps = [f for f in scan.findings if f.is_false_positive]
    tier1 = [f for f in active if f.fix_tier == FixTier.TIER_1_AUTO]
    tier2 = [f for f in active if f.fix_tier == FixTier.TIER_2_REVIEW]

    # Mosca's Theorem: X (shelf life) + Y (migration time est.) > Z (Q-day / compliance horizon)
    est_migration_years = 1 if not tier2 else (2 if len(tier2) <= 5 else 3)
    years_until_deadline = max(0, deadline_year - now_year)
    hndl_at_risk = (scan.data_shelf_life_years + est_migration_years) > years_until_deadline

    metrics = (
        scan.metrics_json.model_dump()
        if hasattr(scan.metrics_json, "model_dump")
        else dict(scan.metrics_json or {})
    )
    score_now = scan.after_score if scan.after_score is not None else scan.before_score

    mosca = {
        "data_shelf_life_years": scan.data_shelf_life_years,
        "estimated_migration_years": est_migration_years,
        "compliance_profile": scan.compliance_profile,
        "compliance_deadline_year": deadline_year,
        "years_until_deadline": years_until_deadline,
        "hndl_at_risk": hndl_at_risk,
        "verdict": (
            f"AT RISK: {scan.data_shelf_life_years}y shelf-life + {est_migration_years}y migration "
            f"exceeds {years_until_deadline}y until {scan.compliance_profile} ({deadline_year}) deadline."
            if hndl_at_risk
            else f"WITHIN WINDOW: migration fits inside {scan.compliance_profile} ({deadline_year}) horizon."
        ),
    }

    lines = [
        f"# QuantumPatch Executive PQC Readiness Report (`{scan.id}`)",
        "",
        f"- **Repository:** {scan.repo_url}",
        f"- **Compliance Profile:** {scan.compliance_profile} (Deadline {deadline_year})",
        f"- **Quantum Readiness Score:** `{scan.before_score}` → **`{score_now}`** / 100",
        f"- **False-Positive Reduction:** `{metrics.get('fp_reduction_pct', 0)}%` ({len(fps)} dismissed with evidence)",
        f"- **AI Cost & Latency:** `${metrics.get('total_cost_usd', 0):.4f}` · `{metrics.get('latency_ms', 0)} ms`",
        "",
        "## Mosca's Theorem (Harvest-Now-Decrypt-Later)",
        "",
        f"> **{mosca['verdict']}**",
        "",
        "## Migration Summary",
        "",
        f"- **Confirmed Findings:** {len(active)} ({len(tier1)} Tier-1 auto-fixable · {len(tier2)} Tier-2 architectural review)",
        f"- **Wave 1 (Immediate Tier-1):** {sum(1 for f in active if f.migration_wave == 1)} finding(s)",
        f"- **Wave 2 (High-Risk Tier-2):** {sum(1 for f in active if f.migration_wave == 2)} finding(s)",
        f"- **Wave 3 (Remaining):** {sum(1 for f in active if f.migration_wave == 3)} finding(s)",
        "",
        "### Active Cryptographic Findings",
        "",
        "| Wave | Tier | Algorithm | Location | Risk | Recommended Target |",
        "|---|---|---|---|---|---|",
    ]
    for f in active:
        lines.append(
            f"| Wave {f.migration_wave} | `{f.fix_tier.value}` | {f.algorithm} | `{f.file_path}:{f.line_start}` | "
            f"{f.risk_score:.1f} | {f.recommended_target} |"
        )

    if dep_audit and dep_audit.get("dependencies"):
        s = dep_audit["summary"]
        lines += [
            "",
            "## Cryptographic Dependencies & Lockfiles",
            "",
            f"- **Detected Crypto Libraries:** {dep_audit['total_crypto_deps']} "
            f"(PQC-ready: {s['pqc_ready']}, Hybrid-capable: {s['hybrid_capable']}, "
            f"Classical-only: {s['classical_only']}, Deprecated/Unsafe: {s['deprecated_unsafe']})",
            "",
            "| Library | Version | Manifest | PQC Status | Upgrade Guidance |",
            "|---|---|---|---|---|",
        ]
        for d in dep_audit["dependencies"][:20]:
            lines.append(
                f"| `{d['name']}` | `{d['version']}` | `{d['manifest_file']}` | `{d['pqc_status']}` | {d['recommended_upgrade']} |"
            )

    if scan.pr_url:
        lines += ["", f"**Live Pull Request:** {scan.pr_url}"]

    markdown = "\n".join(lines) + "\n"
    return {
        "scan_id": scan.id,
        "mosca": mosca,
        "summary": {
            "before_score": scan.before_score,
            "after_score": scan.after_score,
            "confirmed_findings": len(active),
            "false_positives": len(fps),
            "tier_1_count": len(tier1),
            "tier_2_count": len(tier2),
            "metrics": metrics,
        },
        "markdown": markdown,
    }
