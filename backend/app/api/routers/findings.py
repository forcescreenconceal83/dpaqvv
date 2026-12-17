"""Findings across the organization's repositories (each repository's latest finished scan)."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Query, status

from app.api.errors import api_error
from app.auth import AuthContext, require_permission
from app.db.org_findings import (
    SEVERITIES,
    SORTS,
    STATUSES,
    TIERS,
    FindingFilters,
    query_org_findings,
)

router = APIRouter()

_LIST = {"max_length": 50}


def _check(name: str, values: list[str], allowed: tuple[str, ...]) -> None:
    bad = [v for v in values if v not in allowed]
    if bad:
        raise api_error(status.HTTP_400_BAD_REQUEST, f"Unknown {name}: {', '.join(bad[:3])}. "
                        f"Use one of: {', '.join(allowed)}.", "INVALID_FILTER")


@router.get("/api/findings")
async def list_org_findings(
    ctx: AuthContext = Depends(require_permission("org:read")),
    repo: Annotated[list[str], Query(**_LIST)] = [],
    wave: Annotated[list[int], Query(**_LIST)] = [],
    severity: Annotated[list[str], Query(**_LIST)] = [],
    tier: Annotated[list[str], Query(**_LIST)] = [],
    finding_status: Annotated[list[str], Query(alias="status", **_LIST)] = [],
    algorithm: Annotated[list[str], Query(**_LIST)] = [],
    q: Annotated[str, Query(max_length=200)] = "",
    sort: str = "risk",
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0, le=1_000_000)] = 0,
) -> dict[str, object]:
    """Filter values combine with AND across filters and OR within one (`?wave=1&wave=2`).

    tier: tier_1_auto | tier_2a (TLS setting with a hybrid fix) | tier_2_review (other Tier 2) | tier_2c (stored
    or shared data, or key material). status: open | fixed (verified fix) | suppressed | dismissed (false positive). sort: risk
    (highest first) | severity | wave | file | algorithm | repo. `facets` count, for each filter, what each
    value would show with the other filters applied.
    """
    _check("wave", [str(w) for w in wave], ("1", "2", "3"))
    _check("severity", severity, SEVERITIES)
    _check("tier", tier, TIERS)
    _check("status", finding_status, STATUSES)
    _check("sort", [sort], SORTS)
    filters = FindingFilters(repo=repo, wave=wave, severity=severity, tier=tier, status=finding_status,
                             algorithm=algorithm, q=q.strip())
    return await query_org_findings(ctx.org_id, filters, sort=sort, limit=limit, offset=offset)
