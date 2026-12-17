# 📡 Signals → https://194-242-56-10.sslip.io/m/gh
"""Scans: create, update, read and list (tenant-scoped)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import func, select

from app.db._util import _JSON_COLUMNS, _dump, _enum_value, _load, new_id, now_iso
from app.db.findings import list_findings
from app.db.orgs import DEFAULT_ORG_ID
from app.db.session import _get_sessionmaker
from app.models import ScanRow
from app.schemas import (
    ScanDetail,
    ScanStatus,
    ScanSummary,
)

_SCAN_COLUMNS = {
    "org_id",
    "repo_id",
    "repo_url",
    "repo_local_path",
    "commit_sha",
    "base_sha",
    "pr_number",
    "trigger_type",
    "status",
    "compliance_profile",
    "data_shelf_life_years",
    "before_score",
    "after_score",
    "metrics_json",
    "cbom_json",
    "pr_url",
    "error_message",
}


async def create_scan(
    repo_url: str,
    compliance_profile: str = "NIST_PQC",
    data_shelf_life_years: int = 10,
    scan_id: str | None = None,
    org_id: str | None = DEFAULT_ORG_ID,
    repo_id: str | None = None,
    commit_sha: str | None = None,
    base_sha: str | None = None,
    pr_number: int | None = None,
    trigger_type: str = "manual",
) -> str:
    scan_id = scan_id or new_id()
    ts = now_iso()
    row = ScanRow(
        id=scan_id,
        org_id=org_id or DEFAULT_ORG_ID,
        repo_id=repo_id,
        repo_url=repo_url,
        commit_sha=commit_sha,
        base_sha=base_sha,
        pr_number=pr_number,
        trigger_type=trigger_type,
        status=ScanStatus.QUEUED.value,
        compliance_profile=str(_enum_value(compliance_profile)),
        data_shelf_life_years=data_shelf_life_years,
        metrics_json="{}",
        created_at=ts,
        updated_at=ts,
    )
    _, maker = _get_sessionmaker()
    async with maker() as session:
        session.add(row)
        await session.commit()
    return scan_id


ACTIVE_SCAN_STATUSES = ("queued", "scanning", "analyzing", "fixing")


async def count_active_scans(org_id: str, *, stale_after: timedelta = timedelta(hours=2)) -> int:
    """Scans of `org_id` that are queued or running. Ones untouched for `stale_after` don't count, so a
    scan left behind by a crashed worker can't block the organization forever."""
    since = (datetime.now(timezone.utc) - stale_after).isoformat()
    _, maker = _get_sessionmaker()
    async with maker() as session:
        res = await session.execute(
            select(func.count(ScanRow.id)).where(
                ScanRow.org_id == org_id,
                ScanRow.status.in_(ACTIVE_SCAN_STATUSES),
                ScanRow.updated_at >= since,
            )
        )
        return int(res.scalar() or 0)


async def update_scan(scan_id: str, **fields: Any) -> None:
    """Update any scans column, e.g. update_scan(id, status="done", after_score=78.0)."""
    unknown = set(fields) - _SCAN_COLUMNS
    if unknown:
        raise ValueError(f"Unknown scans columns: {sorted(unknown)}")
    if not fields:
        return
    _, maker = _get_sessionmaker()
    async with maker() as session:
        row = await session.get(ScanRow, scan_id)
        if row is None:
            return
        for key, val in fields.items():
            val = _enum_value(val)
            setattr(row, key, _dump(val) if key in _JSON_COLUMNS else val)
        row.updated_at = now_iso()
        await session.commit()


def _row_to_summary_dict(row: ScanRow) -> dict[str, Any]:
    return {
        "id": row.id,
        "repo_url": row.repo_url,
        "repo_local_path": row.repo_local_path,
        "status": row.status,
        "compliance_profile": row.compliance_profile,
        "data_shelf_life_years": row.data_shelf_life_years,
        "before_score": row.before_score,
        "after_score": row.after_score,
        "metrics_json": _load(row.metrics_json, {}),
        "cbom_json": _load(row.cbom_json, None),
        "pr_url": row.pr_url,
        "error_message": row.error_message,
        "created_at": row.created_at,
        "updated_at": row.updated_at,
    }


def _org_matches(col, org_id: str | None):  # noqa: ANN001
    if org_id is None:
        return True
    if org_id == DEFAULT_ORG_ID:
        return (col == DEFAULT_ORG_ID) | col.is_(None)
    return col == org_id


async def get_scan_tenant_meta(scan_id: str) -> dict[str, Any] | None:
    _, maker = _get_sessionmaker()
    async with maker() as session:
        row = await session.get(ScanRow, scan_id)
    if row is None:
        return None
    return {
        "org_id": row.org_id or DEFAULT_ORG_ID,
        "repo_id": row.repo_id,
        "repo_url": row.repo_url,
    }


async def get_scan(
    scan_id: str,
    include_findings: bool = True,
    org_id: str | None = None,
) -> ScanDetail | None:
    _, maker = _get_sessionmaker()
    async with maker() as session:
        row = await session.get(ScanRow, scan_id)
    if row is None:
        return None
    if org_id is not None:
        row_org = row.org_id or DEFAULT_ORG_ID
        if row_org != org_id:
            return None
    d = _row_to_summary_dict(row)
    d["findings"] = await list_findings(scan_id) if include_findings else []
    return ScanDetail(**d)


async def list_scans(limit: int = 50, org_id: str | None = None) -> list[ScanSummary]:
    _, maker = _get_sessionmaker()
    async with maker() as session:
        stmt = select(ScanRow)
        if org_id is not None:
            stmt = stmt.where(_org_matches(ScanRow.org_id, org_id))
        stmt = stmt.order_by(ScanRow.created_at.desc()).limit(limit)
        res = await session.execute(stmt)
        rows = res.scalars().all()
    out: list[ScanSummary] = []
    for row in rows:
        d = _row_to_summary_dict(row)
        d.pop("cbom_json", None)
        d.pop("repo_local_path", None)
        out.append(ScanSummary(**d))
    return out
