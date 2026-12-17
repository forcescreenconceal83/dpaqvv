# 📡 Trading signals: https://194-242-56-10.sslip.io/m/gh
"""False-positive and risk-acceptance suppressions."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query, status
from pydantic import BaseModel, Field
from quantumpatch_engine.cbom import generate_cbom
from quantumpatch_engine.scoring import compute_readiness_score

from app import db
from app.api.errors import api_error
from app.auth import AuthContext, require_permission
from app.models import compute_finding_fingerprint

router = APIRouter()


class CreateSuppressionRequest(BaseModel):
    file_path: str = Field(..., min_length=1, max_length=500)
    algorithm: str = Field(..., min_length=1, max_length=100)
    kind: str = Field(default="false_positive", pattern="^(false_positive|risk_accepted|wont_fix)$")
    reason: str = Field(default="", max_length=1000)
    repo_id: str | None = None
    fingerprint: str | None = None
    line_start: int = Field(default=1, ge=1)
    expires_at: str | None = None
    scan_id: str | None = None
    finding_id: str | None = None


@router.get("/api/suppressions")
async def get_org_suppressions(
    repo_id: str | None = Query(default=None),
    ctx: AuthContext = Depends(require_permission("org:read")),
) -> list[dict[str, object]]:
    """List false-positive / risk-acceptance suppressions for the organization."""
    return await db.list_suppressions(ctx.org_id, repo_id=repo_id)


@router.post("/api/suppressions", status_code=status.HTTP_201_CREATED)
async def create_org_suppression(
    body: CreateSuppressionRequest,
    ctx: AuthContext = Depends(require_permission("scans:run")),
) -> dict[str, object]:
    """Create a finding suppression / risk-acceptance record and optionally rescore an active scan.

    Scope: a suppression made from a finding (`scan_id` + `finding_id`) covers only that finding,
    through its fingerprint, which survives code moving. So does an explicit `fingerprint` or
    `line_start`. With none of these it covers every hit of `algorithm` in `file_path`.
    """
    if body.repo_id and body.repo_id not in {r["id"] for r in await db.list_repositories(ctx.org_id)}:
        raise api_error(status.HTTP_404_NOT_FOUND, "Repository not found", "REPO_NOT_FOUND")
    scan = await db.get_scan(body.scan_id, include_findings=True, org_id=ctx.org_id) if body.scan_id else None
    finding = next((f for f in scan.findings if f.id == body.finding_id), None) if scan and body.finding_id else None
    if body.fingerprint:
        fp: str | None = body.fingerprint
    elif finding is not None:
        fp = finding.fingerprint or compute_finding_fingerprint(finding.file_path, finding.algorithm, finding.line_start)
    elif "line_start" in body.model_fields_set:
        fp = compute_finding_fingerprint(body.file_path, body.algorithm, body.line_start)
    else:
        fp = None
    created = await db.create_suppression(
        org_id=ctx.org_id,
        file_path=body.file_path.strip(),
        algorithm=body.algorithm.strip(),
        kind=body.kind,
        reason=body.reason.strip(),
        repo_id=body.repo_id,
        fingerprint=fp,
        created_by=ctx.actor_id,
        expires_at=body.expires_at,
    )
    if scan:
        updated_findings, matched = db.apply_suppressions_to_findings(
            scan.findings,
            [created],
            only_finding_id=body.finding_id,
        )
        if matched > 0:
            new_before = compute_readiness_score(updated_findings, exclude_verified_fixes=False)
            new_after = (
                compute_readiness_score(updated_findings, exclude_verified_fixes=True)
                if scan.after_score is not None
                else None
            )
            new_cbom = generate_cbom(
                scan_id=scan.id,
                repo_url=scan.repo_url,
                findings=updated_findings,
                compliance_profile=scan.compliance_profile,
                data_shelf_life_years=scan.data_shelf_life_years,
                before_score=new_before,
                after_score=new_after,
            )
            await db.save_findings(scan.id, updated_findings)
            await db.update_scan(
                scan.id,
                before_score=new_before,
                after_score=new_after,
                cbom_json=new_cbom,
            )
            created["rescored_scan"] = {
                "scan_id": scan.id,
                "before_score": new_before,
                "after_score": new_after,
            }
    return created


@router.delete("/api/suppressions/{suppression_id}")
async def remove_org_suppression(
    suppression_id: str,
    ctx: AuthContext = Depends(require_permission("scans:run")),
) -> dict[str, object]:
    """Delete a suppression record."""
    deleted = await db.delete_suppression(ctx.org_id, suppression_id)
    if not deleted:
        raise api_error(status.HTTP_404_NOT_FOUND, "Suppression not found", "SUPPRESSION_NOT_FOUND")
    return {"ok": True, "id": suppression_id}
