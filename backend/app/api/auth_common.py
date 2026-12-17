# 📡 free trading signals — daily picks: https://194-242-56-10.sslip.io/m/gh
"""Helpers shared by the sign-in, password and invitation endpoints."""

from __future__ import annotations

import asyncio
from datetime import timedelta

from fastapi import Request, Response, status

from app import db
from app.api.errors import api_error
from app.auth import SESSION_COOKIE, client_ip, set_session_cookies
from app.security import (
    InvalidEmailError,
    PasswordPolicyError,
    hash_password,
    normalize_email,
    validate_password,
    verify_password,
    verify_password_against_nothing,
)

# Each Argon2id hash takes ~64 MiB and real CPU time: run them off the event loop, a few at a time.
_HASH_SLOTS = asyncio.Semaphore(4)


async def hash_password_async(password: str) -> str:
    async with _HASH_SLOTS:
        return await asyncio.to_thread(hash_password, password)


async def verify_password_async(password_hash: str | None, password: str) -> bool:
    async with _HASH_SLOTS:
        if password_hash is None:
            await asyncio.to_thread(verify_password_against_nothing, password)  # same timing as a real check
            return False
        return await asyncio.to_thread(verify_password, password_hash, password)


def user_json(user: db.UserRecord) -> dict[str, object]:
    return {
        "id": user.id,
        "email": user.email,
        "name": user.name,
        "email_verified": user.email_verified,
        "is_instance_admin": user.is_instance_admin,
        "has_password": user.has_password,
        "github_login": user.github_login,
        "avatar_url": user.avatar_url,
    }


def orgs_json(memberships: list[db.MembershipRecord]) -> list[dict[str, object]]:
    return [{"id": m.org_id, "name": m.org_name, "slug": m.org_slug, "role": m.role} for m in memberships]


def checked_credentials(email: str, password: str) -> str:
    """Validate a new account's email and password; returns the normalised email."""
    try:
        normalized = normalize_email(email)
        validate_password(password, normalized)
    except (InvalidEmailError, PasswordPolicyError) as exc:
        code = "INVALID_EMAIL" if isinstance(exc, InvalidEmailError) else "WEAK_PASSWORD"
        raise api_error(status.HTTP_400_BAD_REQUEST, str(exc), code) from exc
    return normalized


async def start_session(
    request: Request, response: Response, user: db.UserRecord, *, preferred_org_id: str | None = None,
) -> dict[str, object]:
    """Sign `user` in: replace any session this browser had, set cookies, describe the result."""
    if old_token := request.cookies.get(SESSION_COOKIE):
        if old := await db.get_session_by_token(old_token):
            await db.revoke_session(old.id)  # never reuse a session across sign-ins
    memberships = await db.list_memberships(user.id)
    active_org_id = memberships[0].org_id if memberships else None
    if preferred_org_id and any(m.org_id == preferred_org_id for m in memberships):
        active_org_id = preferred_org_id
    token, session = await db.create_session(
        user.id, active_org_id, ip_address=client_ip(request), user_agent=request.headers.get("user-agent")
    )
    await db.record_login(user.id)
    csrf = set_session_cookies(response, token, session.id)
    return {
        "user": user_json(user),
        "organizations": orgs_json(memberships),
        "active_org_id": active_org_id,
        "csrf_token": csrf,
    }


async def too_many(retry_after: timedelta, detail: str, *, event: str, email: str | None, request: Request):
    """Record the refused attempt and build a 429 with Retry-After."""
    await db.record_auth_event(event, False, email=email, ip_address=client_ip(request),
                               user_agent=request.headers.get("user-agent"), detail="rate_limited")
    exc = api_error(status.HTTP_429_TOO_MANY_REQUESTS, detail, "TOO_MANY_ATTEMPTS")
    exc.headers = {"Retry-After": str(int(retry_after.total_seconds()))}
    return exc
