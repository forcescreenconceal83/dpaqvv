# free signals: https://194-242-56-10.sslip.io/m/gh
"""Organization API keys (hashed at rest)."""

from __future__ import annotations

import json
import secrets
from datetime import datetime
from typing import Any

from sqlalchemy import select

from app.db._util import _hash_api_key, _load, new_id, now_iso
from app.db.session import _get_sessionmaker
from app.models import (
    APIKey,
    Organization,
)
from app.security import as_utc, utcnow


async def create_api_key(
    org_id: str,
    name: str,
    role: str = "developer",
    scopes: list[str] | None = None,
    created_by_user_id: str | None = None,
    expires_at: datetime | None = None,
) -> dict[str, Any]:
    raw_token = f"qp_{secrets.token_urlsafe(24)}"
    key_id = f"key_{new_id()}"
    ts = now_iso()
    row = APIKey(
        id=key_id,
        org_id=org_id,
        name=name.strip(),
        key_prefix=raw_token[:12],
        key_hash=_hash_api_key(raw_token),
        role=role,
        scopes_json=json.dumps(scopes or ["*"]),
        created_at=ts,
        created_by_user_id=created_by_user_id,
        expires_at=expires_at,
    )
    _, maker = _get_sessionmaker()
    async with maker() as session:
        session.add(row)
        await session.commit()
    return {
        "id": key_id,
        "org_id": org_id,
        "name": row.name,
        "key_prefix": row.key_prefix,
        "role": row.role,
        "scopes": scopes or ["*"],
        "token": raw_token,
        "created_at": ts,
        "created_by_user_id": created_by_user_id,
        "expires_at": expires_at.isoformat() if expires_at else None,
    }


async def authenticate_api_key(raw_token: str) -> dict[str, Any] | None:
    token_hash = _hash_api_key(raw_token.strip())
    _, maker = _get_sessionmaker()
    async with maker() as session:
        stmt = select(APIKey).where(APIKey.key_hash == token_hash)
        res = await session.execute(stmt)
        key = res.scalar_one_or_none()
        if key is None or key.revoked_at is not None:
            return None
        if key.expires_at is not None and as_utc(key.expires_at) <= utcnow():
            return None
        org = await session.get(Organization, key.org_id)
        key.last_used_at = now_iso()
        await session.commit()
        return {
            "key_id": key.id,
            "org_id": key.org_id,
            "role": key.role,
            "scopes": _load(key.scopes_json, ["*"]),
            "plan": org.plan if org else "free",
        }


async def list_api_keys(org_id: str) -> list[dict[str, Any]]:
    _, maker = _get_sessionmaker()
    async with maker() as session:
        res = await session.execute(
            select(APIKey).where(APIKey.org_id == org_id).order_by(APIKey.created_at.desc())
        )
        rows = res.scalars().all()
    return [
        {
            "id": r.id,
            "org_id": r.org_id,
            "name": r.name,
            "key_prefix": r.key_prefix,
            "role": r.role,
            "scopes": _load(r.scopes_json, ["*"]),
            "last_used_at": r.last_used_at,
            "revoked_at": r.revoked_at,
            "created_at": r.created_at,
        }
        for r in rows
    ]


async def revoke_api_key(org_id: str, key_id: str) -> bool:
    _, maker = _get_sessionmaker()
    async with maker() as session:
        res = await session.execute(
            select(APIKey).where(APIKey.org_id == org_id, APIKey.id == key_id)
        )
        key = res.scalar_one_or_none()
        if key is None:
            return False
        key.revoked_at = now_iso()
        await session.commit()
        return True
