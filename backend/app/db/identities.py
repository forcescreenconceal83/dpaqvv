# 📡 Signals → https://194-242-56-10.sslip.io/m/gh
"""External sign-ins (GitHub now, OIDC later) linked to user accounts.

An identity is found by the provider's own stable user id, never by email: emails change and
can be claimed by someone else at the provider, so they are not proof of who someone is here.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

from sqlalchemy import delete, select, update

from app.db.session import _get_sessionmaker
from app.db.users import NewIdentity, UserRecord, _identity_row
from app.db.users import _to_record as _user_record
from app.models import User, UserIdentity
from app.security import as_utc, utcnow


@dataclass(frozen=True)
class IdentityRecord:
    provider: str
    provider_user_id: str
    email: str | None
    created_at: datetime
    last_used_at: datetime | None


async def sign_in_with_identity(identity: NewIdentity) -> UserRecord | None:
    """The account linked to this external identity (refreshing its profile), or None."""
    _, maker = _get_sessionmaker()
    async with maker() as session:
        found = (
            await session.execute(
                select(UserIdentity, User)
                .join(User, User.id == UserIdentity.user_id)
                .where(UserIdentity.provider == identity.provider,
                       UserIdentity.provider_user_id == identity.provider_user_id)
            )
        ).first()
        if found is None:
            return None
        link, user = found
        link.last_used_at = utcnow()
        link.email = identity.email
        if identity.provider == "github":
            user.github_login = identity.login
            user.avatar_url = identity.avatar_url or user.avatar_url
        await session.commit()
        return _user_record(user)


async def get_identity_owner(provider: str, provider_user_id: str) -> str | None:
    """The user id an external identity is linked to, if any."""
    _, maker = _get_sessionmaker()
    async with maker() as session:
        return (
            await session.execute(select(UserIdentity.user_id).where(
                UserIdentity.provider == provider, UserIdentity.provider_user_id == provider_user_id))
        ).scalar_one_or_none()


async def link_identity(user_id: str, identity: NewIdentity) -> None:
    """Attach an external sign-in to an existing account (the user asked for it while signed in).
    Raises IntegrityError if that identity already belongs to any account."""
    _, maker = _get_sessionmaker()
    async with maker() as session:
        session.add(_identity_row(user_id, identity))
        if identity.provider == "github":
            await session.execute(update(User).where(User.id == user_id)
                                  .values(github_login=identity.login, avatar_url=identity.avatar_url))
        await session.commit()


async def list_identities(user_id: str) -> list[IdentityRecord]:
    _, maker = _get_sessionmaker()
    async with maker() as session:
        rows = (
            await session.execute(select(UserIdentity).where(UserIdentity.user_id == user_id)
                                  .order_by(UserIdentity.provider))
        ).scalars().all()
    return [IdentityRecord(provider=r.provider, provider_user_id=r.provider_user_id, email=r.email,
                           created_at=as_utc(r.created_at),
                           last_used_at=as_utc(r.last_used_at) if r.last_used_at else None) for r in rows]


async def unlink_identity(user_id: str, provider: str) -> bool:
    _, maker = _get_sessionmaker()
    async with maker() as session:
        res = await session.execute(
            delete(UserIdentity).where(UserIdentity.user_id == user_id, UserIdentity.provider == provider)
        )
        if provider == "github":
            await session.execute(update(User).where(User.id == user_id).values(github_login=None))
        await session.commit()
        return res.rowcount > 0


__all__ = ["IdentityRecord", "get_identity_owner", "link_identity", "list_identities", "sign_in_with_identity", "unlink_identity"]
