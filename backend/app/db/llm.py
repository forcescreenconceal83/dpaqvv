"""Bring your own AI key: an organization's providers (keys encrypted at rest) and its AI spend."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any

from sqlalchemy import delete, func, select

from app.db._util import new_id
from app.db.session import _get_sessionmaker
from app.models import LLMProvider, LLMUsage, Organization
from app.security import as_utc, secretbox, utcnow

ROLES = ("primary", "fallback")
COST_FIELDS = ("fast_input_cost_per_1m", "fast_output_cost_per_1m", "strong_input_cost_per_1m",
               "strong_output_cost_per_1m")
LIMIT_FIELDS = ("requests_per_minute", "tokens_per_minute", "max_concurrency")
EDITABLE = ("preset", "label", "base_url", "fast_model", "strong_model", *COST_FIELDS, *LIMIT_FIELDS)


def _context(org_id: str, provider_id: str) -> str:
    return f"llm_provider:{org_id}:{provider_id}"


def _public(row: LLMProvider) -> dict[str, Any]:
    """What the API shows: never the key, only whether there is one and its last 4 characters."""
    return {
        "id": row.id,
        "role": row.role,
        "preset": row.preset,
        "label": row.label,
        "base_url": row.base_url,
        "has_key": bool(row.encrypted_key),
        "key_last4": row.key_last4,
        "fast_model": row.fast_model,
        "strong_model": row.strong_model,
        **{f: getattr(row, f) for f in COST_FIELDS},
        **{f: int(getattr(row, f) or 0) for f in LIMIT_FIELDS},
        "last_tested_at": as_utc(row.last_tested_at).isoformat() if row.last_tested_at else None,
        "last_test_ok": row.last_test_ok,
        "last_test_message": row.last_test_message,
        "created_at": as_utc(row.created_at).isoformat(),
        "updated_at": as_utc(row.updated_at).isoformat(),
    }


def _last4(api_key: str) -> str:
    return api_key[-4:] if len(api_key) >= 12 else ""  # a short key's last 4 would give away too much


@dataclass(frozen=True)
class ProviderSecret:
    """A provider with its decrypted key, for building the AI client. Never serialise this."""

    id: str
    role: str
    base_url: str
    api_key: str
    fast_model: str
    strong_model: str
    costs: tuple[float, float, float, float]
    limits: tuple[int, int, int] = (0, 0, 0)  # requests/min, tokens/min, calls at once

    def __repr__(self) -> str:  # keep the key out of logs and tracebacks
        return f"ProviderSecret(id={self.id!r}, role={self.role!r}, base_url={self.base_url!r}, api_key='***')"


async def list_providers(org_id: str) -> list[dict[str, Any]]:
    _, maker = _get_sessionmaker()
    async with maker() as session:
        rows = (await session.execute(select(LLMProvider).where(LLMProvider.org_id == org_id))).scalars().all()
    return [_public(r) for r in sorted(rows, key=lambda r: ROLES.index(r.role) if r.role in ROLES else 9)]


async def load_provider_secrets(org_id: str) -> dict[str, ProviderSecret]:
    """The org's providers by role, keys decrypted (raises secretbox.SecretBoxError if one can't be)."""
    _, maker = _get_sessionmaker()
    async with maker() as session:
        rows = (await session.execute(select(LLMProvider).where(LLMProvider.org_id == org_id))).scalars().all()
    out: dict[str, ProviderSecret] = {}
    for r in rows:
        key = secretbox.decrypt(r.encrypted_key, _context(org_id, r.id)) if r.encrypted_key else ""
        out[r.role] = ProviderSecret(r.id, r.role, r.base_url, key, r.fast_model, r.strong_model,
                                     tuple(float(getattr(r, f)) for f in COST_FIELDS),  # type: ignore[arg-type]
                                     tuple(int(getattr(r, f) or 0) for f in LIMIT_FIELDS))  # type: ignore[arg-type]
    return out


async def get_provider_secret(org_id: str, provider_id: str) -> ProviderSecret | None:
    for p in (await load_provider_secrets(org_id)).values():
        if p.id == provider_id:
            return p
    return None


async def create_provider(org_id: str, role: str, fields: dict[str, Any], api_key: str,
                          created_by_user_id: str | None) -> dict[str, Any] | None:
    """None when the org already has a provider in that role."""
    provider_id = f"llm_{new_id()}"
    ts = utcnow()
    row = LLMProvider(
        id=provider_id, org_id=org_id, role=role,
        encrypted_key=secretbox.encrypt(api_key, _context(org_id, provider_id)) if api_key else "",
        key_last4=_last4(api_key), created_by_user_id=created_by_user_id, created_at=ts, updated_at=ts,
        **{k: fields[k] for k in EDITABLE if k in fields},
    )
    _, maker = _get_sessionmaker()
    async with maker() as session:
        exists = await session.scalar(select(LLMProvider.id).where(LLMProvider.org_id == org_id,
                                                                    LLMProvider.role == role))
        if exists:
            return None
        session.add(row)
        await session.commit()
        await session.refresh(row)
        return _public(row)


async def update_provider(org_id: str, provider_id: str, fields: dict[str, Any],
                          api_key: str | None) -> dict[str, Any] | None:
    """`api_key` None keeps the stored key, "" removes it, anything else replaces it."""
    _, maker = _get_sessionmaker()
    async with maker() as session:
        row = await session.scalar(select(LLMProvider).where(LLMProvider.org_id == org_id,
                                                             LLMProvider.id == provider_id))
        if row is None:
            return None
        changed_endpoint = any(k in fields and fields[k] != getattr(row, k)
                               for k in ("base_url", "fast_model", "strong_model"))
        for k in EDITABLE:
            if k in fields:
                setattr(row, k, fields[k])
        if api_key is not None:
            row.encrypted_key = secretbox.encrypt(api_key, _context(org_id, row.id)) if api_key else ""
            row.key_last4 = _last4(api_key)
        if api_key is not None or changed_endpoint:  # the last test no longer says anything
            row.last_tested_at, row.last_test_ok, row.last_test_message = None, None, None
        row.updated_at = utcnow()
        await session.commit()
        await session.refresh(row)
        return _public(row)


async def delete_provider(org_id: str, provider_id: str) -> bool:
    _, maker = _get_sessionmaker()
    async with maker() as session:
        res = await session.execute(delete(LLMProvider).where(LLMProvider.org_id == org_id,
                                                              LLMProvider.id == provider_id))
        await session.commit()
        return bool(res.rowcount)


async def record_provider_test(org_id: str, provider_id: str, ok: bool, message: str) -> None:
    _, maker = _get_sessionmaker()
    async with maker() as session:
        row = await session.scalar(select(LLMProvider).where(LLMProvider.org_id == org_id,
                                                             LLMProvider.id == provider_id))
        if row is None:
            return
        row.last_tested_at, row.last_test_ok, row.last_test_message = utcnow(), ok, message[:500]
        await session.commit()


def _month_start(now: datetime) -> datetime:
    return now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)


async def record_llm_usage(org_id: str, cost_usd: float, *, source: str, purpose: str,
                           scan_id: str | None = None) -> None:
    if cost_usd <= 0:
        return
    _, maker = _get_sessionmaker()
    async with maker() as session:
        session.add(LLMUsage(org_id=org_id, scan_id=scan_id, source=source, purpose=purpose[:32],
                             cost_usd=round(float(cost_usd), 6), created_at=utcnow()))
        await session.commit()


async def month_llm_spend(org_id: str, now: datetime | None = None) -> float:
    """This calendar month's (UTC) AI spend for the organization, all sources."""
    start = _month_start(now or utcnow())
    _, maker = _get_sessionmaker()
    async with maker() as session:
        total = await session.scalar(select(func.coalesce(func.sum(LLMUsage.cost_usd), 0.0))
                                     .where(LLMUsage.org_id == org_id, LLMUsage.created_at >= start))
    return round(float(total or 0.0), 6)


async def set_org_llm_budget(org_id: str, monthly_usd: float) -> bool:
    _, maker = _get_sessionmaker()
    async with maker() as session:
        org = await session.get(Organization, org_id)
        if org is None:
            return False
        org.monthly_llm_budget_usd = float(monthly_usd)
        await session.commit()
        return True


async def rewrap_all_provider_keys() -> tuple[int, int]:
    """After rotating QP_MASTER_KEY: rewrap every stored key's data key with the new master key."""
    _, maker = _get_sessionmaker()
    done = total = 0
    async with maker() as session:
        for row in (await session.execute(select(LLMProvider))).scalars().all():
            if not row.encrypted_key:
                continue
            total += 1
            if secretbox.needs_rewrap(row.encrypted_key):
                row.encrypted_key = secretbox.rewrap(row.encrypted_key, _context(row.org_id, row.id))
                done += 1
        await session.commit()
    return done, total
