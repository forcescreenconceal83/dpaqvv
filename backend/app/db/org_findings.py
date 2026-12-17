"""Findings across an organization's repositories: each repository's latest finished scan, filtered,
counted per filter value (facets), sorted and paginated. Backs GET /api/findings."""

from __future__ import annotations

from dataclasses import dataclass, field
from types import SimpleNamespace
from typing import Any

from quantumpatch_engine.scoring import is_finding_verified_fixed
from sqlalchemy import func, select

from app.db._util import _load
from app.db.findings import _row_to_finding
from app.db.scans import _org_matches
from app.db.session import _get_sessionmaker
from app.models import FindingRow, Repository, ScanRow
from app.schemas import ScanStatus

STATUSES = ("open", "fixed", "suppressed", "dismissed")
TIERS = ("tier_1_auto", "tier_2a", "tier_2_review", "tier_2c")
SEVERITIES = ("critical", "high", "medium", "low")
SORTS = ("risk", "severity", "wave", "file", "algorithm", "repo")
_SEVERITY_RANK = {s: i for i, s in enumerate(SEVERITIES)}


@dataclass
class FindingFilters:
    repo: list[str] = field(default_factory=list)          # repository keys (see _repo_key)
    wave: list[int] = field(default_factory=list)
    severity: list[str] = field(default_factory=list)
    tier: list[str] = field(default_factory=list)
    status: list[str] = field(default_factory=list)
    algorithm: list[str] = field(default_factory=list)
    q: str = ""                                            # substring of the file path or algorithm


def _repo_key(repo_id: str | None, repo_url: str) -> str:
    """A repository's identity: its id, or for scans started by URL alone, the normalised URL."""
    if repo_id:
        return repo_id
    return "url:" + repo_url.strip().lower().rstrip("/").removesuffix(".git")


def _repo_name(repo_url: str, full_name: str | None) -> str:
    if full_name:
        return full_name
    parts = repo_url.strip().rstrip("/").removesuffix(".git").split("/")
    return "/".join(parts[-2:]) if len(parts) >= 2 else repo_url


def tier_of(fix_tier: str, data_impact: str, tier2_class: str = "") -> str:
    """tier_2c: stored data or another system depends on it, or key / certificate material. tier_2a: a TLS
    setting with a deterministic hybrid fix (engine tier2.py). tier_2_review: any other Tier-2 finding."""
    if data_impact in {"stored", "external"} or tier2_class == "cross_boundary":
        return "tier_2c"
    return "tier_2a" if tier2_class == "config" else fix_tier


def status_of(is_false_positive: bool, ai_reasoning: str, verification: dict[str, Any]) -> str:
    if is_false_positive:
        return "suppressed" if (ai_reasoning or "").startswith("[Suppressed") else "dismissed"
    if is_finding_verified_fixed(SimpleNamespace(verification_json=verification)):  # the engine's rule
        return "fixed"
    return "open"


async def _latest_scans(org_id: str) -> dict[str, dict[str, Any]]:
    """repo key -> its latest finished scan (id, url, name, time)."""
    _, maker = _get_sessionmaker()
    async with maker() as session:
        rows = (await session.execute(
            select(ScanRow.id, ScanRow.repo_id, ScanRow.repo_url, ScanRow.created_at, Repository.full_name)
            .outerjoin(Repository, Repository.id == ScanRow.repo_id)
            .where(_org_matches(ScanRow.org_id, org_id), ScanRow.status == ScanStatus.DONE.value)
            .order_by(ScanRow.created_at.desc(), ScanRow.id.desc())
        )).all()
    latest: dict[str, dict[str, Any]] = {}
    for scan_id, repo_id, repo_url, created_at, full_name in rows:
        key = _repo_key(repo_id, repo_url)
        if key not in latest:
            latest[key] = {"key": key, "repo_id": repo_id, "repo_url": repo_url,
                           "repo_name": _repo_name(repo_url, full_name), "scan_id": scan_id,
                           "scanned_at": created_at}
    return latest


def _sort_key(sort: str):
    tie = lambda r: (r["repo_name"], r["file_path"], r["line"])
    return {
        "risk": lambda r: (-r["risk"], *tie(r)),
        "severity": lambda r: (_SEVERITY_RANK.get(r["severity"], 9), -r["risk"], *tie(r)),
        "wave": lambda r: (r["wave"], -r["risk"], *tie(r)),
        "file": lambda r: (r["file_path"], r["line"], r["repo_name"]),
        "algorithm": lambda r: (r["algorithm"], -r["risk"], *tie(r)),
        "repo": lambda r: (r["repo_name"], -r["risk"], r["file_path"], r["line"]),
    }[sort]


async def query_org_findings(org_id: str, filters: FindingFilters, *, sort: str = "risk", limit: int = 50,
                             offset: int = 0) -> dict[str, Any]:
    latest = await _latest_scans(org_id)
    by_scan = {s["scan_id"]: s for s in latest.values()}
    if not by_scan:
        return {"items": [], "total": 0, "limit": limit, "offset": offset, "facets": _empty_facets(),
                "repositories": []}

    _, maker = _get_sessionmaker()
    async with maker() as session:
        light = (await session.execute(
            select(FindingRow.id, FindingRow.scan_id, FindingRow.file_path, FindingRow.line_start,
                   FindingRow.algorithm, FindingRow.severity, FindingRow.migration_wave, FindingRow.fix_tier,
                   FindingRow.data_impact, FindingRow.tier2_class, FindingRow.is_false_positive,
                   func.substr(FindingRow.ai_reasoning, 1, 11),  # enough for "[Suppressed"
                   FindingRow.verification_json, FindingRow.risk_score)
            .where(FindingRow.scan_id.in_(list(by_scan)))
        )).all()

    rows: list[dict[str, Any]] = []
    for (fid, scan_id, path, line, algo, sev, wave, fix_tier, impact, t2, is_fp, reasoning, ver, risk) in light:
        scan = by_scan[scan_id]
        rows.append({
            "id": fid, "scan_id": scan_id, "repo": scan["key"], "repo_name": scan["repo_name"],
            "file_path": path, "line": line, "algorithm": algo, "severity": sev, "wave": int(wave),
            "tier": tier_of(fix_tier, impact or "", t2 or ""),
            # Only a verification with a re-scan result can be a verified fix: skip parsing the rest.
            "status": status_of(bool(is_fp), reasoning or "",
                                (_load(ver, {}) or {}) if ver and "rescan_clean" in ver else {}),
            "risk": float(risk or 0.0),
        })

    selected = sorted((r for r in rows if not _failing(r, filters)), key=_sort_key(sort))
    page = selected[offset:offset + limit]

    full: dict[str, FindingRow] = {}
    if page:
        async with maker() as session:
            res = await session.execute(select(FindingRow).where(FindingRow.id.in_([r["id"] for r in page])))
            full = {row.id: row for row in res.scalars().all()}

    items = []
    for r in page:
        scan = by_scan[r["scan_id"]]
        items.append({
            **_row_to_finding(full[r["id"]]).model_dump(mode="json"),
            "status": r["status"],
            "tier": r["tier"],
            "repo_key": scan["key"],
            "repo_id": scan["repo_id"],
            "repo_url": scan["repo_url"],
            "repo_name": scan["repo_name"],
            "scanned_at": scan["scanned_at"],
        })

    return {
        "items": items,
        "total": len(selected),
        "limit": limit,
        "offset": offset,
        "facets": _facets(rows, filters),
        "repositories": sorted(
            ({"key": s["key"], "repo_id": s["repo_id"], "name": s["repo_name"], "repo_url": s["repo_url"],
              "scan_id": s["scan_id"], "scanned_at": s["scanned_at"]} for s in latest.values()),
            key=lambda s: s["name"].lower()),
    }


def _empty_facets() -> dict[str, dict[str, int]]:
    return {"repo": {}, "wave": {}, "severity": {}, "tier": {}, "status": {}, "algorithm": {}}


_DIMS = ("repo", "wave", "severity", "tier", "status", "algorithm")


def _failing(row: dict[str, Any], f: FindingFilters) -> list[str]:
    """The filters a row fails (the text search counts as a filter no facet ignores)."""
    out = [d for d in _DIMS if getattr(f, d) and row[d] not in getattr(f, d)]
    if f.q:
        needle = f.q.lower()
        if needle not in row["file_path"].lower() and needle not in row["algorithm"].lower():
            out.append("q")
    return out


def _facets(rows: list[dict[str, Any]], filters: FindingFilters) -> dict[str, dict[str, int]]:
    """For each filter, how many findings each of its values would show, given the other filters.

    One pass: a row failing no filter counts in every facet; failing exactly one, only in that one's.
    """
    counts: dict[str, dict[str, int]] = {d: {} for d in _DIMS}
    for r in rows:
        failing = _failing(r, filters)
        if len(failing) > 1 or failing == ["q"]:
            continue
        for d in (failing or _DIMS):
            k = str(r[d])
            counts[d][k] = counts[d].get(k, 0) + 1
    return {d: dict(sorted(c.items(), key=lambda kv: (-kv[1], kv[0]))) for d, c in counts.items()}
