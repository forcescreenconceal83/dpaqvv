"""TLS / post-quantum key-exchange probes and monitored TLS endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query, status
from pydantic import BaseModel, Field

from app import db
from app.api.errors import api_error
from app.auth import AuthContext, require_permission
from app.quotas import get_plan_limits
from app.rate_limit import limit_requests
from app.schemas import TLSCheckRequest, TLSProbeResult
from app.tls_probe import probe_tls

router = APIRouter()


@router.post(
    "/api/tls-check",
    response_model=TLSProbeResult,
    dependencies=[Depends(limit_requests("public", "RATE_LIMIT_PUBLIC_PER_MIN", 30))],
)
async def tls_check(
    body: TLSCheckRequest,
    ctx: AuthContext = Depends(require_permission("scans:run")),
) -> TLSProbeResult:
    """Live TLS Probe (delegates to app.tls_probe backed by quantumpatch_engine.tls)."""
    try:
        result = await probe_tls(domain=body.domain.strip(), port=body.port, org_id=ctx.org_id)
        return TLSProbeResult(**result)
    except NotImplementedError as exc:
        raise api_error(status.HTTP_503_SERVICE_UNAVAILABLE, str(exc), "TLS_PROBE_NOT_READY") from exc
    except Exception as exc:
        raise api_error(status.HTTP_502_BAD_GATEWAY, f"TLS probe failed: {exc}", "TLS_PROBE_ERROR") from exc


@router.get("/api/tls-probes", response_model=list[TLSProbeResult])
async def get_tls_probes(
    limit: int = Query(default=30, ge=1, le=100),
    ctx: AuthContext = Depends(require_permission("org:read")),
) -> list[TLSProbeResult]:
    """Return recent persisted live TLS probes from SQLite tls_probes."""
    return await db.list_tls_probes(limit=limit, org_id=ctx.org_id)


class CreateTLSEndpointRequest(BaseModel):
    domain: str = Field(..., min_length=2, max_length=255)
    port: int = Field(default=443, ge=1, le=65535)


@router.get("/api/tls-endpoints")
async def get_org_tls_endpoints(ctx: AuthContext = Depends(require_permission("org:read"))) -> list[dict[str, object]]:
    """List monitored TLS domains for the active organization."""
    return await db.list_tls_endpoints(ctx.org_id)


@router.post("/api/tls-endpoints", status_code=status.HTTP_201_CREATED)
async def add_org_tls_endpoint(
    body: CreateTLSEndpointRequest,
    ctx: AuthContext = Depends(require_permission("tls:manage")),
) -> dict[str, object]:
    """Register a TLS domain endpoint for ongoing PQC readiness monitoring."""
    limits = get_plan_limits(ctx.plan)
    existing = await db.list_tls_endpoints(ctx.org_id)
    clean_domain = body.domain.strip().lower()
    already_exists = any(e["domain"] == clean_domain and int(e["port"]) == body.port for e in existing)
    if not already_exists and len(existing) >= int(limits["tls_endpoints_limit"]):
        raise api_error(
            status.HTTP_403_FORBIDDEN,
            f"Monitored TLS endpoint limit ({limits['tls_endpoints_limit']}) reached for current plan.",
            "QUOTA_EXCEEDED",
        )
    return await db.upsert_tls_endpoint(ctx.org_id, clean_domain, body.port)


@router.delete("/api/tls-endpoints/{endpoint_id}")
async def remove_org_tls_endpoint(
    endpoint_id: str,
    ctx: AuthContext = Depends(require_permission("tls:manage")),
) -> dict[str, object]:
    """Remove a monitored TLS endpoint."""
    deleted = await db.delete_tls_endpoint(ctx.org_id, endpoint_id)
    if not deleted:
        raise api_error(status.HTTP_404_NOT_FOUND, "TLS endpoint not found", "TLS_ENDPOINT_NOT_FOUND")
    return {"ok": True, "id": endpoint_id}


@router.post(
    "/api/tls-endpoints/{endpoint_id}/probe",
    response_model=TLSProbeResult,
    dependencies=[Depends(limit_requests("public", "RATE_LIMIT_PUBLIC_PER_MIN", 30))],
)
async def probe_org_tls_endpoint(
    endpoint_id: str,
    ctx: AuthContext = Depends(require_permission("scans:run")),
) -> TLSProbeResult:
    """Trigger a live TLS 1.3 / PQC probe for a monitored workspace endpoint and update its posture."""
    ep = await db.get_tls_endpoint(ctx.org_id, endpoint_id)
    if not ep:
        raise api_error(status.HTTP_404_NOT_FOUND, "TLS endpoint not found", "TLS_ENDPOINT_NOT_FOUND")
    try:
        result = await probe_tls(
            domain=str(ep["domain"]),
            port=int(ep["port"]),
            org_id=ctx.org_id,
            endpoint_id=str(ep["id"]),
        )
        return TLSProbeResult(**result)
    except Exception as exc:
        raise api_error(status.HTTP_502_BAD_GATEWAY, f"TLS probe failed: {exc}", "TLS_PROBE_ERROR") from exc
