"""Backend TLS probe wrapper over `quantumpatch_engine.tls` with SQLite persistence."""

from __future__ import annotations

from typing import Any

from quantumpatch_engine.tls import (
    CERT_KEY_OIDS,
    CURVE_OIDS,
    GROUPS,
    HRR_RANDOM,
    LEGACY_SUITES,
    LEGACY_TIMEOUT_S,
    LEGACY_VERSIONS,
    PQC_GROUPS,
    TIMEOUT_S,
    TLSProbeError,
    probe_tls as _pure_probe_tls,
    probe_tls_sync,
)


async def probe_tls(
    domain: str,
    port: int = 443,
    org_id: str | None = None,
    endpoint_id: str | None = None,
) -> dict[str, Any]:
    """Run live TLS/PQC probe via quantumpatch_engine and persist best-effort to app.db."""
    result = await _pure_probe_tls(domain, port)
    try:
        from app import db
        from app.schemas import TLSProbeResult

        saved = await db.save_tls_probe(
            TLSProbeResult(**result),
            org_id=org_id or db.DEFAULT_ORG_ID,
            endpoint_id=endpoint_id,
        )
        result["id"] = saved.id
        result["created_at"] = saved.created_at
    except Exception:  # noqa: BLE001
        pass
    return result


__all__ = [
    "CERT_KEY_OIDS",
    "CURVE_OIDS",
    "GROUPS",
    "HRR_RANDOM",
    "LEGACY_SUITES",
    "LEGACY_TIMEOUT_S",
    "LEGACY_VERSIONS",
    "PQC_GROUPS",
    "TIMEOUT_S",
    "TLSProbeError",
    "probe_tls",
    "probe_tls_sync",
]
