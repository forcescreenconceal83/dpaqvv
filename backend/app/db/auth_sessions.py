# 📡 Trading signals: https://194-242-56-10.sslip.io/m/gh
"""Browser sessions and the authentication event log.

The session cookie carries a random token; the database stores only its SHA-256 hash.
A session is valid while it is not revoked, its sliding expiry has not passed, its
absolute lifetime has not passed, and its user is still active.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta

from sqlalchemy import func, select, update

from app.db._util import new_id
from app.db.session import _get_sessionmaker
from app.models import AuthEvent, SessionRow, User
from app.security import as_utc, hash_token, new_token, utcnow

SESSION_IDLE_LIFETIME = timedelta(days=14)  # sliding: extended while the session is used
SESSION_ABSOLUTE_LIFETIME = timedelta(days=30)  # hard limit: sign in again after this
_TOUCH_INTERVAL = timedelta(minutes=5)  # avoid a database write on every request


@dataclass(frozen=True)
class SessionRecord:
    id: str
    user_id: str
    active_org_id: str | None
    created_at: datetime
    last_seen_at: datetime
    expires_at: datetime
    ip_address: str | None
    user_agent: str | None


def _to_record(row: SessionRow) -> SessionRecord:
    return SessionRecord(
        id=row.id,
        user_id=row.user_id,
        active_org_id=row.active_org_id,
        created_at=as_utc(row.created_at),
        last_seen_at=as_utc(row.last_seen_at),
        expires_at=as_utc(row.expires_at),
        ip_address=row.ip_address,
        user_agent=row.user_agent,
    )


async def create_session(
    user_id: str,
    active_org_id: str | None,
    ip_address: str | None = None,
    user_agent: str | None = None,
) -> tuple[str, SessionRecord]:
    """Start a session. Returns (token for the cookie, session). The token is never stored."""
    token = new_token()
    now = utcnow()
    row = SessionRow(
        id=f"ses_{new_id()}",
        token_hash=hash_token(token),
        user_id=user_id,
        active_org_id=active_org_id,
        created_at=now,
        last_seen_at=now,
        expires_at=now + SESSION_IDLE_LIFETIME,
        absolute_expires_at=now + SESSION_ABSOLUTE_LIFETIME,
        ip_address=(ip_address or "")[:64] or None,
        user_agent=(user_agent or "")[:512] or None,
    )
    _, maker = _get_sessionmaker()
    async with maker() as session:
        session.add(row)
        await session.commit()
    return token, _to_record(row)


async def get_session_by_token(token: str) -> SessionRecord | None:
    """Return the live session for a cookie token, extending its sliding expiry; else None."""
    if not token:
        return None
    _, maker = _get_sessionmaker()
    async with maker() as session:
        found = (
            await session.execute(
                select(SessionRow, User.is_active)
                .join(User, User.id == SessionRow.user_id)
                .where(SessionRow.token_hash == hash_token(token))
            )
        ).first()
        if found is None:
            return None
        row, user_active = found
        now = utcnow()
        absolute_expiry = as_utc(row.absolute_expires_at)
        if row.revoked_at is not None or not user_active or as_utc(row.expires_at) <= now or absolute_expiry <= now:
            return None
        if now - as_utc(row.last_seen_at) >= _TOUCH_INTERVAL:
            row.last_seen_at = now
            row.expires_at = min(now + SESSION_IDLE_LIFETIME, absolute_expiry)
            await session.commit()
        return _to_record(row)


async def list_user_sessions(user_id: str) -> list[SessionRecord]:
    """Active sessions of a user, most recently used first."""
    now = utcnow()
    _, maker = _get_sessionmaker()
    async with maker() as session:
        rows = (
            await session.execute(
                select(SessionRow)
                .where(SessionRow.user_id == user_id, SessionRow.revoked_at.is_(None), SessionRow.expires_at > now)
                .order_by(SessionRow.last_seen_at.desc())
            )
        ).scalars()
        return [_to_record(r) for r in rows if as_utc(r.absolute_expires_at) > now]


async def set_session_org(session_id: str, org_id: str) -> None:
    _, maker = _get_sessionmaker()
    async with maker() as session:
        await session.execute(update(SessionRow).where(SessionRow.id == session_id).values(active_org_id=org_id))
        await session.commit()


async def revoke_session(session_id: str, user_id: str | None = None) -> bool:
    """Revoke one session (optionally only if it belongs to user_id). True if it was active."""
    conditions = [SessionRow.id == session_id, SessionRow.revoked_at.is_(None)]
    if user_id is not None:
        conditions.append(SessionRow.user_id == user_id)
    _, maker = _get_sessionmaker()
    async with maker() as session:
        res = await session.execute(update(SessionRow).where(*conditions).values(revoked_at=utcnow()))
        await session.commit()
        return res.rowcount == 1


async def revoke_user_sessions(user_id: str, except_session_id: str | None = None) -> int:
    """Revoke every session of a user (sign out everywhere, password change, deactivation)."""
    conditions = [SessionRow.user_id == user_id, SessionRow.revoked_at.is_(None)]
    if except_session_id is not None:
        conditions.append(SessionRow.id != except_session_id)
    _, maker = _get_sessionmaker()
    async with maker() as session:
        res = await session.execute(update(SessionRow).where(*conditions).values(revoked_at=utcnow()))
        await session.commit()
        return res.rowcount


# --------------------------------------------------------------------------- security log


async def record_auth_event(
    event: str,
    success: bool,
    *,
    user_id: str | None = None,
    email: str | None = None,
    ip_address: str | None = None,
    user_agent: str | None = None,
    detail: str | None = None,
) -> None:
    _, maker = _get_sessionmaker()
    async with maker() as session:
        session.add(
            AuthEvent(
                event=event[:48],
                success=success,
                user_id=user_id,
                email=(email or "")[:320] or None,
                ip_address=(ip_address or "")[:64] or None,
                user_agent=(user_agent or "")[:512] or None,
                detail=detail,
                created_at=utcnow(),
            )
        )
        await session.commit()


async def count_recent_events(
    event: str,
    *,
    success: bool | None = None,
    email: str | None = None,
    ip_address: str | None = None,
    within: timedelta,
) -> int:
    """How many `event` entries (optionally only successes or failures) an account or IP had recently."""
    conditions = [AuthEvent.event == event, AuthEvent.created_at > utcnow() - within]
    if success is not None:
        conditions.append(AuthEvent.success.is_(success))
    if email is not None:
        conditions.append(AuthEvent.email == email)
    if ip_address is not None:
        conditions.append(AuthEvent.ip_address == ip_address)
    _, maker = _get_sessionmaker()
    async with maker() as session:
        return int((await session.execute(select(func.count(AuthEvent.id)).where(*conditions))).scalar() or 0)


async def count_recent_failures(*, email: str | None = None, ip_address: str | None = None, within: timedelta) -> int:
    """Failed sign-ins for an account or an IP in the recent window (used for lockout)."""
    return await count_recent_events("login", success=False, email=email, ip_address=ip_address, within=within)


__all__ = [
    "SESSION_ABSOLUTE_LIFETIME",
    "SESSION_IDLE_LIFETIME",
    "SessionRecord",
    "count_recent_events",
    "count_recent_failures",
    "create_session",
    "get_session_by_token",
    "list_user_sessions",
    "record_auth_event",
    "revoke_session",
    "revoke_user_sessions",
    "set_session_org",
]
