"""Shared route helpers."""

from __future__ import annotations

from fastapi import status

from app import db
from app.api.errors import api_error
from app.auth import AuthContext
from app.schemas import ScanDetail


async def get_scan_or_404(scan_id: str, ctx: AuthContext) -> ScanDetail:
    """Load a scan (with findings) scoped to the caller's organization, or raise 404."""
    scan = await db.get_scan(scan_id, include_findings=True, org_id=ctx.org_id)
    if not scan:
        raise api_error(status.HTTP_404_NOT_FOUND, f"Scan '{scan_id}' not found", "SCAN_NOT_FOUND")
    return scan
