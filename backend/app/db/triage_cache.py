# 📡 free trading signals — daily picks: https://194-242-56-10.sslip.io/m/gh
"""Remembered AI triage verdicts (see app.models.TriageVerdict)."""

from __future__ import annotations

import json
import os
from datetime import timedelta
from typing import Any

from sqlalchemy import delete, select

from app.db.session import _get_sessionmaker
from app.models import TriageVerdict
from app.security import as_utc, utcnow

# Bump when the analyst prompt or the verdict's meaning changes: older verdicts are then ignored.
VERDICT_VERSION = "1"


def cache_days() -> int:
    """How old a remembered verdict may be and still be used (0 turns remembering off)."""
    try:
        return max(0, int(os.getenv("QP_AI_VERDICT_CACHE_DAYS", "30")))
    except ValueError:
        return 30


async def cached_verdicts(org_id: str, repo_url: str, fingerprints: list[str], *, compliance_profile: str,
                          data_shelf_life_years: int) -> dict[str, dict[str, Any]]:
    """The newest usable verdict per fingerprint, for this organization and repository only."""
    days = cache_days()
    wanted = [f for f in fingerprints if f]
    if not days or not wanted:
        return {}
    since = utcnow() - timedelta(days=days)
    _, maker = _get_sessionmaker()
    async with maker() as session:
        rows = (await session.execute(
            select(TriageVerdict).where(
                TriageVerdict.org_id == org_id, TriageVerdict.repo_url == repo_url,
                TriageVerdict.fingerprint.in_(wanted), TriageVerdict.compliance_profile == compliance_profile,
                TriageVerdict.data_shelf_life_years == data_shelf_life_years,
                TriageVerdict.version == VERDICT_VERSION, TriageVerdict.created_at >= since,
            ).order_by(TriageVerdict.created_at.desc(), TriageVerdict.id.desc())
        )).scalars().all()
    out: dict[str, dict[str, Any]] = {}
    for r in rows:
        if r.fingerprint in out:
            continue
        try:
            verdict = json.loads(r.verdict_json)
        except ValueError:
            continue
        if isinstance(verdict, dict):
            out[r.fingerprint] = {**verdict, "_decided_at": as_utc(r.created_at).date().isoformat(),
                                  "_scan_id": r.scan_id}
    return out


async def remember_verdicts(org_id: str, repo_url: str, verdicts: dict[str, dict[str, Any]], *,
                            compliance_profile: str, data_shelf_life_years: int, scan_id: str | None) -> int:
    """Store fresh AI verdicts by fingerprint (replacing older ones for the same key)."""
    fresh = {fp: v for fp, v in verdicts.items() if fp and isinstance(v, dict)}
    if not fresh or not cache_days():
        return 0
    now = utcnow()
    _, maker = _get_sessionmaker()
    async with maker() as session:
        await session.execute(delete(TriageVerdict).where(
            TriageVerdict.org_id == org_id, TriageVerdict.repo_url == repo_url,
            TriageVerdict.fingerprint.in_(list(fresh)), TriageVerdict.compliance_profile == compliance_profile,
            TriageVerdict.data_shelf_life_years == data_shelf_life_years))
        session.add_all(TriageVerdict(
            org_id=org_id, repo_url=repo_url, fingerprint=fp, compliance_profile=compliance_profile,
            data_shelf_life_years=data_shelf_life_years, version=VERDICT_VERSION,
            verdict_json=json.dumps({k: v for k, v in verdict.items() if not k.startswith("_")}),
            scan_id=scan_id, created_at=now) for fp, verdict in fresh.items())
        await session.commit()
    return len(fresh)
