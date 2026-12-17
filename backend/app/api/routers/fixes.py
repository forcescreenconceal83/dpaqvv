# 📡 free trading signals — daily picks: https://194-242-56-10.sslip.io/m/gh
"""Fixes and pull requests across the organization's repositories (each repository's latest finished scan)."""

from __future__ import annotations

from fastapi import APIRouter, Depends

from app.auth import AuthContext, require_permission
from app.db.org_fixes import query_org_fixes

router = APIRouter()


@router.get("/api/fixes")
async def list_org_fixes(ctx: AuthContext = Depends(require_permission("org:read"))) -> dict[str, object]:
    """Items of kind tier1 | tier2a | tier2b | blocked, with status ready (verified, waiting for its pull request) |
    pr_open | blocked (not applied, with the reason in `detail`) | done (nothing left to open), plus counts per status.
    A ready tier2a/tier2b item opens with POST /api/scans/{scan_id}/tier2-pr {"change": change_id}."""
    return await query_org_fixes(ctx.org_id)
