"""Remediation: Graph 2 auto-fix, GitHub pull requests, and the AI patch refiner."""

from __future__ import annotations

import logging

from fastapi import APIRouter, Depends, status
from pydantic import BaseModel, Field

from app import db
from app.api.deps import get_scan_or_404
from app.api.errors import api_error
from app.auth import AuthContext, require_permission
from app.github_pr import GitHubPRError, create_pull_request, create_tier2_pull_request
from app.graphs import refine_finding_patch
from app.graphs.tier2_agent import CHANGE_ID_RE
from app.rate_limit import limit_requests
from app.schemas import (
    Finding,
    FixAcceptedResponse,
    GitHubPRRequest,
    GitHubPRResponse,
    RefineFindingRequest,
    ScanStatus,
    TraceEventType,
)
from app.services.jobs import dispatch_fix, is_fix_running

logger = logging.getLogger("quantumpatch")

router = APIRouter()


@router.post(
    "/api/scans/{scan_id}/fix",
    response_model=FixAcceptedResponse,
    status_code=status.HTTP_202_ACCEPTED,
    dependencies=[Depends(limit_requests("fixes", "RATE_LIMIT_FIXES_PER_MIN", 10))],
)
async def fix_scan(
    scan_id: str,
    ctx: AuthContext = Depends(require_permission("scans:run", scope="fix")),
) -> FixAcceptedResponse:
    """Enqueue LangGraph Graph 2 (Remediate & Self-Verify) and return 202 {scan_id, status: fixing}."""
    scan = await get_scan_or_404(scan_id, ctx)
    if not scan.repo_local_path:
        raise api_error(
            status.HTTP_400_BAD_REQUEST,
            "Scan repository local path is missing; re-run scan before auto-fix.",
            "FIX_PRECONDITION_FAILED",
        )

    if is_fix_running(scan_id) or scan.status == ScanStatus.FIXING:
        raise api_error(status.HTTP_409_CONFLICT, "A fix is already running for this scan", "FIX_ALREADY_RUNNING")
    if scan.status in (ScanStatus.QUEUED, ScanStatus.SCANNING, ScanStatus.ANALYZING):
        raise api_error(
            status.HTTP_409_CONFLICT,
            f"Scan is still {getattr(scan.status, 'value', scan.status)}; wait for it to finish before auto-fix.",
            "SCAN_NOT_READY",
        )

    prev_status = scan.status
    await db.update_scan(scan_id, status=ScanStatus.FIXING)
    await dispatch_fix(scan_id, prev_status)
    return FixAcceptedResponse(scan_id=scan_id, status=ScanStatus.FIXING)


@router.post(
    "/api/scans/{scan_id}/pr",
    response_model=GitHubPRResponse,
    dependencies=[Depends(limit_requests("public", "RATE_LIMIT_PUBLIC_PER_MIN", 30))],
)
async def open_scan_pr(
    scan_id: str,
    body: GitHubPRRequest | None = None,
    ctx: AuthContext = Depends(require_permission("scans:run", scope="fix")),
) -> GitHubPRResponse:
    """Open a real GitHub Pull Request with verified Tier-1 patches + CBOM summary."""
    scan = await get_scan_or_404(scan_id, ctx)
    req_title = body.title if body else None
    include_patches = body.include_tier_1_patches if body else True
    await db.emit_event(
        scan_id=scan_id,
        event_type=TraceEventType.TOOL_CALL,
        stage="github_pr",
        tool_name="github_pr",
        message="Opening live GitHub pull request with verified patches & CBOM...",
    )
    try:
        pr_res = await create_pull_request(
            scan,
            GitHubPRRequest(title=req_title, include_tier_1_patches=include_patches),
        )
        pr_data = pr_res.model_dump()
    except NotImplementedError as exc:
        raise api_error(status.HTTP_503_SERVICE_UNAVAILABLE, str(exc), "PR_MODULE_NOT_READY") from exc
    except Exception as exc:
        err_status = int(getattr(exc, "status_code", status.HTTP_502_BAD_GATEWAY))
        err_code = str(getattr(exc, "code", "GITHUB_PR_ERROR"))
        if hasattr(exc, "detail"):  # our own errors carry a message meant for the user
            err_detail = str(exc.detail)
        else:  # anything else may hold internals (tokens in URLs, stack details): log it, say less
            logger.exception("GitHub PR creation failed for scan %s", scan_id)
            err_detail = f"GitHub PR creation failed ({type(exc).__name__}). The server log has the details."
        await db.emit_event(
            scan_id=scan_id,
            event_type=TraceEventType.ERROR,
            stage="github_pr",
            message=err_detail,
            payload={"code": err_code},
        )
        raise api_error(err_status, err_detail, err_code) from exc

    pr_url = str(pr_data.get("pr_url") or pr_data.get("html_url") or "")
    branch_name = str(pr_data.get("branch_name") or f"quantumpatch/pqc-{scan_id}")
    pr_title = str(pr_data.get("title") or req_title or f"QuantumPatch: Post-Quantum Security Remediation ({scan_id})")
    if pr_url:
        await db.update_scan(scan_id, pr_url=pr_url)
        await db.emit_event(
            scan_id=scan_id,
            event_type=TraceEventType.OBSERVATION,
            stage="github_pr",
            tool_name="github_pr",
            message=f"Pull request opened: {pr_url}",
            payload={"pr_url": pr_url, "branch_name": branch_name, "title": pr_title},
        )
    return GitHubPRResponse(scan_id=scan_id, pr_url=pr_url, branch_name=branch_name, title=pr_title)


class Tier2PRRequest(BaseModel):
    change: str = Field(min_length=8, max_length=40, pattern=CHANGE_ID_RE)


@router.post(
    "/api/scans/{scan_id}/tier2-pr",
    response_model=GitHubPRResponse,
    dependencies=[Depends(limit_requests("public", "RATE_LIMIT_PUBLIC_PER_MIN", 30))],
)
async def open_tier2_pr(
    scan_id: str,
    body: Tier2PRRequest,
    ctx: AuthContext = Depends(require_permission("scans:run", scope="fix")),
) -> GitHubPRResponse:
    """Open the pull request for a verified Tier 2a or Tier 2b change, separate from the Tier-1 PR."""
    scan = await get_scan_or_404(scan_id, ctx)
    await db.emit_event(scan_id=scan_id, event_type=TraceEventType.TOOL_CALL, stage="github_pr", tool_name="github_pr",
                        message=f"Opening the Tier 2 pull request for {body.change}...")
    try:
        res = await create_tier2_pull_request(scan, body.change)
    except GitHubPRError as exc:
        await db.emit_event(scan_id=scan_id, event_type=TraceEventType.ERROR, stage="github_pr", message=exc.detail,
                            payload={"code": exc.code})
        raise api_error(exc.status_code, exc.detail, exc.code) from exc
    updated = []
    for f in scan.findings:
        v = f.verification_json if isinstance(f.verification_json, dict) else f.verification_json.model_dump()
        if v.get("change_id") == body.change:
            updated.append(f.model_copy(update={"verification_json": {**v, "pr_url": res.pr_url}}))
    if updated:
        await db.save_findings(scan_id, updated)
    await db.emit_event(scan_id=scan_id, event_type=TraceEventType.OBSERVATION, stage="github_pr", tool_name="github_pr",
                        message=f"Tier 2 pull request opened: {res.pr_url}", payload=res.model_dump())
    return res


@router.post(
    "/api/scans/{scan_id}/findings/{finding_id}/refine",
    response_model=Finding,
    dependencies=[Depends(limit_requests("fixes", "RATE_LIMIT_FIXES_PER_MIN", 10))],
)
async def refine_finding(
    scan_id: str,
    finding_id: str,
    body: RefineFindingRequest,
    ctx: AuthContext = Depends(require_permission("scans:run", scope="fix")),
) -> Finding:
    """Interactive AI Patch Refiner: updates a single finding's unified diff from user prompt."""
    scan = await get_scan_or_404(scan_id, ctx)
    if not scan.repo_local_path:
        raise api_error(status.HTTP_400_BAD_REQUEST, "Repository local path unavailable", "REPO_NOT_AVAILABLE")

    target_finding = next((f for f in scan.findings if f.id == finding_id), None)
    if not target_finding:
        raise api_error(status.HTTP_404_NOT_FOUND, f"Finding '{finding_id}' not found", "FINDING_NOT_FOUND")

    try:
        return await refine_finding_patch(
            scan_id=scan_id,
            finding=target_finding,
            repo_local_path=scan.repo_local_path,
            instruction=body.instruction,
        )
    except Exception as exc:
        logger.exception("Refine patch failed for scan %s finding %s", scan_id, finding_id, exc_info=exc)
        raise api_error(status.HTTP_500_INTERNAL_SERVER_ERROR, "Patch refinement failed", "REFINE_ERROR") from exc
