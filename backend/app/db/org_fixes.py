# 📡 free trading signals — daily picks: https://194-242-56-10.sslip.io/m/gh
"""Fixes and pull requests across an organization's repositories (each repository's latest finished scan).
Backs GET /api/fixes, the "Fixes & PRs" page.

One item per change a person can act on:
- tier1: the scan's Tier-1 fixes (verified, reverted, skipped), and the Tier-1 pull request once opened;
- tier2a / tier2b: one saved change each (verification_json.change_id), verified in isolation and waiting for its
  own pull request ("ready") or already opened ("pr_open");
- blocked: Tier-2 findings that were not attempted or didn't pass, with the reason (unmet preconditions, no AI...).
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

from quantumpatch_engine.scoring import is_finding_verified_fixed
from sqlalchemy import select

from app.db._util import _load
from app.db.org_findings import _latest_scans, tier_of
from app.db.session import _get_sessionmaker
from app.models import FindingRow, ScanRow

STATUSES = ("ready", "pr_open", "blocked", "done")


def _verification(raw: Any) -> dict[str, Any]:
    data = _load(raw, {}) if isinstance(raw, str) else raw
    return data if isinstance(data, dict) else {}


def _tier1_item(scan: dict[str, Any], rows: list[tuple], pr_url: str | None) -> dict[str, Any] | None:
    verified, reverted, skipped, files = [], [], [], set()
    for fid, file_path, _line, _alg, ver in rows:
        if is_finding_verified_fixed(SimpleNamespace(verification_json=ver)):  # the engine's rule
            verified.append(fid)
            files.add(file_path)
        elif ver.get("reverted"):
            reverted.append(fid)
        elif ver.get("skipped"):
            skipped.append(fid)
    if not (verified or reverted or skipped or pr_url):
        return None
    status = "pr_open" if pr_url else ("ready" if verified else "done")
    parts = [f"{len(verified)} verified"] + ([f"{len(reverted)} reverted"] if reverted else []) + \
        ([f"{len(skipped)} skipped"] if skipped else [])
    return {"kind": "tier1", "change_id": "", "title": f"Tier 1 fixes ({', '.join(parts)})", "status": status,
            "pr_url": pr_url or "", "files": sorted(files), "finding_ids": verified + reverted + skipped,
            "detail": "" if verified or pr_url else "No fix passed verification in the last run.",
            "counts": {"verified": len(verified), "reverted": len(reverted), "skipped": len(skipped)}}


def _tier2_items(rows: list[tuple]) -> list[dict[str, Any]]:
    changes: dict[str, dict[str, Any]] = {}
    blocked: dict[str, dict[str, Any]] = {}
    for fid, file_path, line, algorithm, ver in rows:
        change_id = str(ver.get("change_id") or "")
        if change_id and (ver.get("tier2_auto") or ver.get("tier2_agent")):
            item = changes.setdefault(change_id, {
                "kind": "tier2b" if change_id.startswith("tier2b-") else "tier2a", "change_id": change_id,
                "title": (f"Accept ML-DSA alongside {ver.get('protocol') or algorithm}" if ver.get("tier2_agent")
                          else f"Hybrid key exchange in {file_path}"),
                "status": "ready", "pr_url": "", "files": [], "finding_ids": [], "detail": "",
                "summary": str(ver.get("summary") or ""), "switch": ver.get("switch") or {},
                "sandbox": str(ver.get("sandbox_reason") or "")})
            item["finding_ids"].append(fid)
            for f in ver.get("changed_files") or [file_path]:
                if f not in item["files"]:
                    item["files"].append(f)
            if ver.get("pr_url"):
                item["status"], item["pr_url"] = "pr_open", str(ver["pr_url"])
        elif ver.get("skipped") or (ver.get("reverted") and not change_id):
            reason = str(ver.get("skip_reason") or "Reverted: it didn't pass verification.")
            key = str(ver.get("protocol") or reason)
            item = blocked.setdefault(key, {"kind": "blocked", "change_id": "", "status": "blocked", "pr_url": "",
                                            "title": f"Tier 2 not applied: {algorithm}", "files": [],
                                            "finding_ids": [], "detail": reason})
            item["finding_ids"].append(fid)
            if file_path not in item["files"]:
                item["files"].append(file_path)
    return [*changes.values(), *blocked.values()]


async def query_org_fixes(org_id: str) -> dict[str, Any]:
    latest = await _latest_scans(org_id)
    by_scan = {s["scan_id"]: s for s in latest.values()}
    if not by_scan:
        return {"items": [], "counts": {s: 0 for s in STATUSES}}
    _, maker = _get_sessionmaker()
    async with maker() as session:
        prs = dict((await session.execute(select(ScanRow.id, ScanRow.pr_url).where(ScanRow.id.in_(list(by_scan)))))
                   .all())
        rows = (await session.execute(
            select(FindingRow.id, FindingRow.scan_id, FindingRow.file_path, FindingRow.line_start, FindingRow.algorithm,
                   FindingRow.fix_tier, FindingRow.data_impact, FindingRow.tier2_class, FindingRow.verification_json)
            .where(FindingRow.scan_id.in_(list(by_scan)), FindingRow.is_false_positive == 0)  # an integer column
        )).all()
    tier1: dict[str, list[tuple]] = {}
    tier2: dict[str, list[tuple]] = {}
    for fid, scan_id, file_path, line, algorithm, fix_tier, data_impact, tier2_class, raw in rows:
        ver = _verification(raw)
        if not ver:
            continue
        entry = (fid, file_path, line, algorithm, ver)
        tier = tier_of(str(fix_tier), str(data_impact or ""), str(tier2_class or ""))
        (tier1 if tier == "tier_1_auto" else tier2).setdefault(scan_id, []).append(entry)

    items: list[dict[str, Any]] = []
    for scan_id, scan in by_scan.items():
        found = [t for t in [_tier1_item(scan, tier1.get(scan_id, []), prs.get(scan_id))] if t]
        found += _tier2_items(tier2.get(scan_id, []))
        for item in found:
            items.append({**item, "scan_id": scan_id, "repo_key": scan["key"], "repo_name": scan["repo_name"],
                          "repo_url": scan["repo_url"], "scanned_at": scan["scanned_at"]})
    order = {"ready": 0, "pr_open": 1, "blocked": 2, "done": 3}
    items.sort(key=lambda i: (order[i["status"]], i["repo_name"], i["kind"], i["title"]))
    counts = {s: sum(1 for i in items if i["status"] == s) for s in STATUSES}
    return {"items": items, "counts": counts}
