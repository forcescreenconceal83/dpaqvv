# free signals: https://194-242-56-10.sslip.io/m/gh
"""Organization-wide readiness portfolio aggregates."""

from __future__ import annotations

from typing import Any

from sqlalchemy import select

from app.db.orgs import get_org, get_org_monthly_spend_usd
from app.db.repos import list_repositories
from app.db.scans import list_scans
from app.db.session import _get_sessionmaker
from app.db.suppressions import list_suppressions
from app.db.tls import list_tls_endpoints
from app.models import FindingRow
from app.schemas import (
    ScanStatus,
    ScanSummary,
)


async def get_portfolio_summary(org_id: str) -> dict[str, Any]:
    org = await get_org(org_id)
    scans = await list_scans(limit=100, org_id=org_id)
    repos = await list_repositories(org_id)
    spend = await get_org_monthly_spend_usd(org_id)
    suppressions = await list_suppressions(org_id)
    tls_endpoints = await list_tls_endpoints(org_id)

    done_scans = [s for s in scans if s.status == ScanStatus.DONE]
    latest_by_repo: dict[str, ScanSummary] = {}
    for s in done_scans:
        if s.repo_url not in latest_by_repo:
            latest_by_repo[s.repo_url] = s

    scores = [
        float(s.after_score if s.after_score is not None else s.before_score)
        for s in latest_by_repo.values()
        if (s.after_score if s.after_score is not None else s.before_score) is not None
    ]
    avg_readiness = round(sum(scores) / len(scores), 1) if scores else 0.0

    # Aggregate active waves across latest scans per repo
    wave_counts = {"wave_1": 0, "wave_2": 0, "wave_3": 0}
    _, maker = _get_sessionmaker()
    latest_ids = [s.id for s in latest_by_repo.values()]
    if latest_ids:
        async with maker() as session:
            res = await session.execute(
                select(FindingRow.migration_wave).where(
                    FindingRow.scan_id.in_(latest_ids),
                    FindingRow.is_false_positive == 0,
                )
            )
            for (wave,) in res.all():
                key = f"wave_{int(wave)}"
                if key in wave_counts:
                    wave_counts[key] += 1

    leaderboard = [
        {
            "repo_url": s.repo_url,
            "latest_scan_id": s.id,
            "before_score": s.before_score,
            "after_score": s.after_score,
            "effective_score": s.after_score if s.after_score is not None else s.before_score,
            "compliance_profile": s.compliance_profile,
            "pr_url": s.pr_url,
            "updated_at": s.updated_at,
        }
        for s in latest_by_repo.values()
    ]
    leaderboard.sort(key=lambda item: float(item["effective_score"] or 0.0), reverse=True)

    trend = [
        {
            "scan_id": s.id,
            "repo_url": s.repo_url,
            "score": s.after_score if s.after_score is not None else s.before_score,
            "created_at": s.created_at,
        }
        for s in reversed(done_scans[:20])
        if (s.after_score if s.after_score is not None else s.before_score) is not None
    ]

    return {
        "organization": org,
        "aggregate_readiness_score": avg_readiness,
        "total_repos": len(repos),
        "scanned_repos": len(latest_by_repo),
        "total_scans": len(scans),
        "active_waves": wave_counts,
        "active_suppressions": len(suppressions),
        "monitored_tls_endpoints": len(tls_endpoints),
        "monthly_llm_spend_usd": spend,
        "monthly_llm_budget_usd": org["monthly_llm_budget_usd"] if org else 1.0,
        "leaderboard": leaderboard,
        "trend": trend,
    }
