# 📡 Signals → https://194-242-56-10.sslip.io/m/gh
"""Monitored TLS endpoints and persisted TLS probe results."""

from __future__ import annotations

from typing import Any

from sqlalchemy import select

from app.db._util import _dump, _load, new_id, now_iso
from app.db.orgs import DEFAULT_ORG_ID
from app.db.scans import _org_matches
from app.db.session import _get_sessionmaker
from app.models import (
    TLSEndpointRow,
    TLSProbeRow,
)
from app.schemas import TLSProbeResult


async def upsert_tls_endpoint(org_id: str, domain: str, port: int = 443) -> dict[str, Any]:
    clean_domain = domain.strip().lower()
    _, maker = _get_sessionmaker()
    ts = now_iso()
    async with maker() as session:
        res = await session.execute(
            select(TLSEndpointRow).where(
                TLSEndpointRow.org_id == org_id,
                TLSEndpointRow.domain == clean_domain,
                TLSEndpointRow.port == port,
            )
        )
        ep = res.scalar_one_or_none()
        if ep is None:
            ep = TLSEndpointRow(
                id=f"tls_{new_id()}",
                org_id=org_id,
                domain=clean_domain,
                port=port,
                created_at=ts,
            )
            session.add(ep)
            await session.commit()
        return {
            "id": ep.id,
            "org_id": ep.org_id,
            "domain": ep.domain,
            "port": ep.port,
            "last_status": ep.last_status,
            "last_pqc_hybrid": ep.last_pqc_hybrid,
            "last_checked_at": ep.last_checked_at,
            "created_at": ep.created_at,
        }


async def list_tls_endpoints(org_id: str) -> list[dict[str, Any]]:
    _, maker = _get_sessionmaker()
    async with maker() as session:
        res = await session.execute(
            select(TLSEndpointRow)
            .where(TLSEndpointRow.org_id == org_id)
            .order_by(TLSEndpointRow.created_at.desc())
        )
        rows = res.scalars().all()
    return [
        {
            "id": r.id,
            "org_id": r.org_id,
            "domain": r.domain,
            "port": r.port,
            "last_status": r.last_status,
            "last_pqc_hybrid": r.last_pqc_hybrid,
            "last_checked_at": r.last_checked_at,
            "created_at": r.created_at,
        }
        for r in rows
    ]


async def get_tls_endpoint(org_id: str, endpoint_id: str) -> dict[str, Any] | None:
    _, maker = _get_sessionmaker()
    async with maker() as session:
        res = await session.execute(
            select(TLSEndpointRow).where(
                TLSEndpointRow.org_id == org_id,
                TLSEndpointRow.id == endpoint_id,
            )
        )
        r = res.scalar_one_or_none()
        if r is None:
            return None
        return {
            "id": r.id,
            "org_id": r.org_id,
            "domain": r.domain,
            "port": r.port,
            "last_status": r.last_status,
            "last_pqc_hybrid": r.last_pqc_hybrid,
            "last_checked_at": r.last_checked_at,
            "created_at": r.created_at,
        }


async def delete_tls_endpoint(org_id: str, endpoint_id: str) -> bool:
    _, maker = _get_sessionmaker()
    async with maker() as session:
        res = await session.execute(
            select(TLSEndpointRow).where(
                TLSEndpointRow.org_id == org_id,
                TLSEndpointRow.id == endpoint_id,
            )
        )
        row = res.scalar_one_or_none()
        if row is None:
            return False
        await session.delete(row)
        await session.commit()
        return True


async def save_tls_probe(
    result: TLSProbeResult,
    org_id: str | None = DEFAULT_ORG_ID,
    endpoint_id: str | None = None,
) -> TLSProbeResult:
    probe = result.model_copy(update={"id": result.id or new_id(), "created_at": now_iso()})
    row = TLSProbeRow(
        id=probe.id,
        org_id=org_id or DEFAULT_ORG_ID,
        endpoint_id=endpoint_id,
        domain=probe.domain,
        port=probe.port,
        tls_version=probe.tls_version,
        cipher=probe.cipher,
        cert_algo=probe.cert_algo,
        pqc_hybrid_supported=int(bool(probe.pqc_hybrid_supported)),
        negotiated_group=probe.negotiated_group,
        raw_json=_dump(probe.raw_json) or "{}",
        created_at=str(probe.created_at),
    )
    resolved_org = org_id or DEFAULT_ORG_ID
    clean_domain = probe.domain.strip().lower()
    _, maker = _get_sessionmaker()
    async with maker() as session:
        ep = await session.get(TLSEndpointRow, endpoint_id) if endpoint_id else None
        if ep is None:
            res = await session.execute(
                select(TLSEndpointRow).where(
                    TLSEndpointRow.org_id == resolved_org,
                    TLSEndpointRow.domain == clean_domain,
                    TLSEndpointRow.port == probe.port,
                )
            )
            ep = res.scalar_one_or_none()
        if ep is not None:
            row.endpoint_id = ep.id
            ep.last_pqc_hybrid = bool(probe.pqc_hybrid_supported)
            ep.last_status = str((probe.raw_json or {}).get("verdict_level") or probe.tls_version or "probed")
            ep.last_checked_at = str(probe.created_at)
        await session.merge(row)
        await session.commit()
    return probe


async def list_tls_probes(limit: int = 20, org_id: str | None = None) -> list[TLSProbeResult]:
    _, maker = _get_sessionmaker()
    async with maker() as session:
        stmt = select(TLSProbeRow)
        if org_id is not None:
            stmt = stmt.where(_org_matches(TLSProbeRow.org_id, org_id))
        res = await session.execute(stmt.order_by(TLSProbeRow.created_at.desc()).limit(limit))
        rows = res.scalars().all()
    out: list[TLSProbeResult] = []
    for row in rows:
        out.append(
            TLSProbeResult(
                id=row.id,
                domain=row.domain,
                port=row.port,
                tls_version=row.tls_version,
                cipher=row.cipher,
                cert_algo=row.cert_algo,
                pqc_hybrid_supported=bool(row.pqc_hybrid_supported),
                negotiated_group=row.negotiated_group,
                raw_json=_load(row.raw_json, {}),
                created_at=row.created_at,
            )
        )
    return out
