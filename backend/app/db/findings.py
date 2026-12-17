"""Scan findings persistence."""

from __future__ import annotations

from typing import Any

from sqlalchemy import select

from app.db._util import _JSON_COLUMNS, _dump, _enum_value, _load
from app.db.session import _get_sessionmaker
from app.models import (
    FindingRow,
    compute_finding_fingerprint,
)
from app.schemas import Finding

_FINDING_COLUMNS = {
    "fingerprint",
    "file_path",
    "line_start",
    "line_end",
    "language",
    "algorithm",
    "standard_ref",
    "is_false_positive",
    "severity",
    "migration_wave",
    "vulnerability_score",
    "base_urgency_score",
    "urgency_score",
    "exposure_score",
    "risk_score",
    "data_context",
    "ai_reasoning",
    "code_snippet",
    "fix_tier",
    "recommended_target",
    "patch_diff",
    "verification_json",
    "data_impact",
    "data_impact_reason",
    "data_impact_plan",
    "tier2_class",
    "tier2_reason",
    "tier2_preconditions_json",
}


def _finding_to_row(f: Finding, scan_id: str) -> FindingRow:
    data = f.model_copy(update={"scan_id": scan_id}).model_dump(mode="json")
    return FindingRow(
        id=data["id"],
        scan_id=scan_id,
        fingerprint=data.get("fingerprint")
        or compute_finding_fingerprint(data["file_path"], data["algorithm"], data["line_start"]),
        file_path=data["file_path"],
        line_start=int(data["line_start"]),
        line_end=int(data["line_end"]),
        language=data["language"],
        algorithm=data["algorithm"],
        standard_ref=data.get("standard_ref", ""),
        is_false_positive=int(bool(data.get("is_false_positive", False))),
        severity=data["severity"],
        migration_wave=int(data["migration_wave"]),
        vulnerability_score=float(data.get("vulnerability_score", 0.0)),
        base_urgency_score=data.get("base_urgency_score"),
        urgency_score=float(data.get("urgency_score", 0.0)),
        exposure_score=float(data.get("exposure_score", 0.0)),
        risk_score=float(data.get("risk_score", 0.0)),
        data_context=data.get("data_context", ""),
        ai_reasoning=data.get("ai_reasoning", ""),
        code_snippet=data.get("code_snippet", ""),
        fix_tier=data["fix_tier"],
        recommended_target=data.get("recommended_target", ""),
        patch_diff=data.get("patch_diff", ""),
        verification_json=_dump(data.get("verification_json", {})) or "{}",
        data_impact=data.get("data_impact", ""),
        data_impact_reason=data.get("data_impact_reason", ""),
        data_impact_plan=data.get("data_impact_plan", ""),
        tier2_class=data.get("tier2_class", ""),
        tier2_reason=data.get("tier2_reason", ""),
        tier2_preconditions_json=_dump(data.get("tier2_preconditions") or []),
    )


async def save_findings(scan_id: str, findings: list[Finding]) -> None:
    """Upsert findings (by id), keeping scan_id, fingerprint, and base_urgency_score current."""
    if not findings:
        return
    _, maker = _get_sessionmaker()
    async with maker() as session:
        for f in findings:
            await session.merge(_finding_to_row(f, scan_id))
        await session.commit()


async def update_finding(finding_id: str, **fields: Any) -> None:
    unknown = set(fields) - _FINDING_COLUMNS
    if unknown:
        raise ValueError(f"Unknown findings columns: {sorted(unknown)}")
    if not fields:
        return
    _, maker = _get_sessionmaker()
    async with maker() as session:
        row = await session.get(FindingRow, finding_id)
        if row is None:
            return
        for key, val in fields.items():
            val = _enum_value(val)
            if key in _JSON_COLUMNS:
                val = _dump(val)
            elif key == "is_false_positive":
                val = int(bool(val))
            setattr(row, key, val)
        await session.commit()


def _row_to_finding(row: FindingRow) -> Finding:
    return Finding(
        id=row.id,
        scan_id=row.scan_id,
        file_path=row.file_path,
        line_start=row.line_start,
        line_end=row.line_end,
        language=row.language,
        algorithm=row.algorithm,
        standard_ref=row.standard_ref,
        is_false_positive=bool(row.is_false_positive),
        severity=row.severity,
        migration_wave=row.migration_wave,  # type: ignore[arg-type]
        vulnerability_score=row.vulnerability_score,
        base_urgency_score=row.base_urgency_score,
        urgency_score=row.urgency_score,
        exposure_score=row.exposure_score,
        risk_score=row.risk_score,
        data_context=row.data_context,
        ai_reasoning=row.ai_reasoning,
        code_snippet=row.code_snippet,
        fix_tier=row.fix_tier,
        recommended_target=row.recommended_target,
        patch_diff=row.patch_diff,
        verification_json=_load(row.verification_json, {}),
        fingerprint=row.fingerprint or "",
        data_impact=row.data_impact or "",
        data_impact_reason=row.data_impact_reason or "",
        data_impact_plan=row.data_impact_plan or "",
        tier2_class=row.tier2_class or "",
        tier2_reason=row.tier2_reason or "",
        tier2_preconditions=_load(row.tier2_preconditions_json, []) or [],
    )


async def list_findings(scan_id: str) -> list[Finding]:
    _, maker = _get_sessionmaker()
    async with maker() as session:
        res = await session.execute(
            select(FindingRow)
            .where(FindingRow.scan_id == scan_id)
            .order_by(FindingRow.risk_score.desc(), FindingRow.file_path, FindingRow.line_start)
        )
        rows = res.scalars().all()
    return [_row_to_finding(row) for row in rows]


async def get_finding(finding_id: str) -> Finding | None:
    _, maker = _get_sessionmaker()
    async with maker() as session:
        row = await session.get(FindingRow, finding_id)
        if row is None:
            return None
        return next((f for f in await list_findings(row.scan_id) if f.id == finding_id), None)
