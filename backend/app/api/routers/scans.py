# 📡 free trading signals — daily picks: https://194-242-56-10.sslip.io/m/gh
"""Scan lifecycle: create, list, compare, read, and re-profile."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Query, status
from quantumpatch_engine.scanner import validate_github_repo_url
from quantumpatch_engine.scoring import compute_readiness_score, rescore_findings

from app import db
from app.api.deps import get_scan_or_404
from app.api.errors import api_error
from app.auth import AuthContext, require_permission
from app.quotas import check_scan_quota
from app.rate_limit import limit_requests
from app.schemas import (
    ProfileUpdateRequest,
    ScanCreateRequest,
    ScanCreateResponse,
    ScanDetail,
    ScanStatus,
    ScanSummary,
)
from app.services.jobs import dispatch_scan

router = APIRouter()


@router.post(
    "/api/scans",
    response_model=ScanCreateResponse,
    status_code=status.HTTP_202_ACCEPTED,
    dependencies=[Depends(limit_requests("scans", "RATE_LIMIT_SCANS_PER_MIN", 10))],
)
async def create_scan(
    body: ScanCreateRequest,
    ctx: AuthContext = Depends(require_permission("scans:run")),
) -> ScanCreateResponse:
    """Launch Graph 1 (Scan & Plan) asynchronously and return 202 {scan_id, status}."""
    try:
        repo_url = validate_github_repo_url(body.repo_url)
    except ValueError as exc:
        raise api_error(status.HTTP_400_BAD_REQUEST, str(exc), "INVALID_REPO_URL") from exc

    await check_scan_quota(ctx.org_id)
    scan_id = uuid.uuid4().hex[:12]
    await db.create_scan(
        scan_id=scan_id,
        repo_url=repo_url,
        compliance_profile=body.compliance_profile,
        data_shelf_life_years=body.data_shelf_life_years,
        org_id=ctx.org_id,
    )
    await dispatch_scan(
        scan_id=scan_id,
        repo_url=repo_url,
        compliance_profile=body.compliance_profile,
        data_shelf_life_years=body.data_shelf_life_years,
    )
    return ScanCreateResponse(scan_id=scan_id, status=ScanStatus.QUEUED)


@router.get("/api/scans", response_model=list[ScanSummary])
async def get_scans(ctx: AuthContext = Depends(require_permission("org:read"))) -> list[ScanSummary]:
    """Return scan history ordered newest-first for launcher & instant SQLite replay."""
    return await db.list_scans(limit=50, org_id=ctx.org_id)


# Must be registered before `/api/scans/{scan_id}` so "compare" isn't captured as a scan id.
@router.get("/api/scans/compare")
async def compare_scans(
    a: str = Query(..., description="First scan_id"),
    b: str = Query(..., description="Second scan_id"),
    ctx: AuthContext = Depends(require_permission("org:read")),
) -> dict[str, object]:
    """Compare two scans side-by-side (readiness scores, finding deltas, FP %, cost, latency)."""
    scan_a = await get_scan_or_404(a, ctx)
    scan_b = await get_scan_or_404(b, ctx)

    def _side(s: ScanDetail) -> dict[str, object]:
        active = [f for f in s.findings if not f.is_false_positive]
        metrics = s.metrics_json.model_dump() if hasattr(s.metrics_json, "model_dump") else dict(s.metrics_json or {})
        return {
            "id": s.id,
            "repo_url": s.repo_url,
            "compliance_profile": s.compliance_profile,
            "data_shelf_life_years": s.data_shelf_life_years,
            "before_score": s.before_score,
            "after_score": s.after_score,
            "confirmed_findings": len(active),
            "false_positives": len(s.findings) - len(active),
            "algorithms": sorted({f.algorithm for f in active}),
            "metrics": metrics,
        }

    eff_a = scan_a.after_score if scan_a.after_score is not None else (scan_a.before_score or 0.0)
    eff_b = scan_b.after_score if scan_b.after_score is not None else (scan_b.before_score or 0.0)
    return {
        "scan_a": _side(scan_a),
        "scan_b": _side(scan_b),
        "delta": {
            "score_diff": round(eff_b - eff_a, 1),
            "confirmed_diff": len([f for f in scan_b.findings if not f.is_false_positive])
            - len([f for f in scan_a.findings if not f.is_false_positive]),
        },
    }


@router.get("/api/scans/{scan_id}", response_model=ScanDetail)
async def get_scan(scan_id: str, ctx: AuthContext = Depends(require_permission("org:read"))) -> ScanDetail:
    """Return full scan details, readiness scores, measured metrics, waves 1-3, and findings."""
    return await get_scan_or_404(scan_id, ctx)


@router.patch("/api/scans/{scan_id}/profile", response_model=ScanDetail)
async def update_scan_profile(
    scan_id: str,
    body: ProfileUpdateRequest,
    ctx: AuthContext = Depends(require_permission("scans:run")),
) -> ScanDetail:
    """Live rescore findings & readiness score when switching NIST/CNSA/EU or shelf-life slider."""
    scan = await get_scan_or_404(scan_id, ctx)

    rescored = rescore_findings(
        scan.findings,
        compliance_profile=body.compliance_profile,
        data_shelf_life_years=body.data_shelf_life_years,
    )
    new_before = compute_readiness_score(rescored, exclude_verified_fixes=False)
    new_after = (
        compute_readiness_score(rescored, exclude_verified_fixes=True)
        if scan.after_score is not None
        else None
    )
    await db.save_findings(scan_id, rescored)
    await db.update_scan(
        scan_id,
        compliance_profile=body.compliance_profile,
        data_shelf_life_years=body.data_shelf_life_years,
        before_score=new_before,
        after_score=new_after,
    )
    updated = await db.get_scan(scan_id, include_findings=True)
    assert updated is not None
    return updated
