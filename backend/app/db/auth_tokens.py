# free signals: https://194-242-56-10.sslip.io/m/gh
"""Single-use emailed tokens: password reset and email verification.

Only the SHA-256 hash of a token is stored. Issuing a new token for a user and purpose
cancels any earlier unused one, so only the most recent email's link works.
"""

from __future__ import annotations

from datetime import timedelta

from sqlalchemy import select, update

from app.db._util import new_id
from app.db.session import _get_sessionmaker
from app.models import AuthToken
from app.security import as_utc, hash_token, new_token, utcnow

PASSWORD_RESET = "password_reset"
VERIFY_EMAIL = "verify_email"
TOKEN_LIFETIMES = {
    PASSWORD_RESET: timedelta(hours=1),
    VERIFY_EMAIL: timedelta(days=2),
}


async def create_auth_token(user_id: str, purpose: str) -> str:
    """Issue a token (returned once, for the email link) and cancel older unused ones."""
    lifetime = TOKEN_LIFETIMES[purpose]  # KeyError on an unknown purpose
    token = new_token()
    now = utcnow()
    _, maker = _get_sessionmaker()
    async with maker() as session:
        await session.execute(
            update(AuthToken)
            .where(AuthToken.user_id == user_id, AuthToken.purpose == purpose, AuthToken.used_at.is_(None))
            .values(used_at=now)
        )
        session.add(AuthToken(id=f"atk_{new_id()}", token_hash=hash_token(token), purpose=purpose, user_id=user_id,
                              created_at=now, expires_at=now + lifetime))
        await session.commit()
    return token


async def peek_auth_token(token: str, purpose: str) -> str | None:
    """The user id behind a still-usable token, without using it up."""
    if not token:
        return None
    _, maker = _get_sessionmaker()
    async with maker() as session:
        row = (
            await session.execute(
                select(AuthToken).where(AuthToken.token_hash == hash_token(token), AuthToken.purpose == purpose)
            )
        ).scalar_one_or_none()
    if row is None or row.used_at is not None or as_utc(row.expires_at) <= utcnow():
        return None
    return row.user_id


async def consume_auth_token(token: str, purpose: str) -> str | None:
    """Use a token: returns its user id, or None if it is unknown, expired, already used or
    for another purpose. Atomic, so a token works exactly once even if submitted twice at once."""
    if not token:
        return None
    now = utcnow()
    _, maker = _get_sessionmaker()
    async with maker() as session:
        row = (
            await session.execute(
                select(AuthToken).where(AuthToken.token_hash == hash_token(token), AuthToken.purpose == purpose)
            )
        ).scalar_one_or_none()
        if row is None or row.used_at is not None or as_utc(row.expires_at) <= now:
            return None
        claimed = await session.execute(
            update(AuthToken).where(AuthToken.id == row.id, AuthToken.used_at.is_(None)).values(used_at=now)
        )
        await session.commit()
        return row.user_id if claimed.rowcount == 1 else None


__all__ = ["PASSWORD_RESET", "TOKEN_LIFETIMES", "VERIFY_EMAIL", "consume_auth_token", "create_auth_token", "peek_auth_token"]
