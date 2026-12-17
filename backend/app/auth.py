# 📡 Trading signals: https://194-242-56-10.sslip.io/m/gh
"""Authentication and authorization for every API request.

Who is calling is resolved in this order:

1. API key: `X-API-Key: qp_...` or `Authorization: Bearer qp_...` (CLI, CI, MCP, scripts).
2. Session cookie `qp_session` (the web app). The role comes from the user's membership
   in the session's active organization. Writes also need a valid CSRF token and Origin.
3. Dev mode only (QP_DEV_MODE=true): anonymous admin of the default organization.
4. Otherwise: 401.

Routes declare what they need with `require_permission("scans:run")`; see
app/security/permissions.py for the role -> permission table. Account endpoints (who am I,
my sessions, switch organization) use `require_session` instead.
"""

from __future__ import annotations

from dataclasses import dataclass

from fastapi import Depends, HTTPException, Request, Response, status

from app import db
from app.db.auth_sessions import SESSION_ABSOLUTE_LIFETIME
from app.security.config import allowed_origins, cookies_secure, is_dev_mode
from app.security.csrf import (
    CSRF_HEADER,
    SAFE_METHODS,
    csrf_token_for,
    csrf_token_valid,
)
from app.security.permissions import (
    ALL_PERMISSIONS,
    SCOPES,
    has_permission,
    scope_for,
    scopes_allow,
)

SESSION_COOKIE = "qp_session"
CSRF_COOKIE = "qp_csrf"
NO_ORG_ROLE = "none"  # identity-only context: signed in, but not a member of any organization


@dataclass(frozen=True)
class AuthContext:
    org_id: str
    role: str
    scopes: list[str]
    plan: str
    auth_method: str  # "session" | "api_key" | "dev"
    actor_id: str  # user id, API key id, or "anonymous"
    user_id: str | None = None
    session_id: str | None = None


def _auth_error(status_code: int, detail: str, code: str) -> HTTPException:
    return HTTPException(status_code=status_code, detail={"detail": detail, "code": code})


def _api_key_from(request: Request) -> str | None:
    api_key = (request.headers.get("x-api-key") or "").strip()
    if api_key:
        return api_key
    auth_header = request.headers.get("authorization") or ""
    if auth_header.lower().startswith("bearer "):
        token = auth_header[7:].strip()
        if token.startswith("qp_"):
            return token
        raise _auth_error(status.HTTP_401_UNAUTHORIZED, "Unsupported bearer token; use an API key (qp_...)",
                          "INVALID_TOKEN")
    return None


def reject_foreign_origin(request: Request) -> None:
    """Browsers send Origin on POSTs: refuse ones from other sites (also stops login CSRF)."""
    origin = (request.headers.get("origin") or "").rstrip("/")
    if origin and origin not in allowed_origins():
        raise _auth_error(status.HTTP_403_FORBIDDEN, "Request origin not allowed", "CSRF_ORIGIN_REJECTED")


def client_ip(request: Request) -> str | None:
    # Behind a reverse proxy, run uvicorn with --proxy-headers / --forwarded-allow-ips so this
    # is the real client address rather than the proxy's.
    return request.client.host if request.client else None


def set_session_cookies(response: Response, token: str, session_id: str) -> str:
    """Attach the session cookie (HttpOnly) and the CSRF cookie (readable by our JS). Returns the CSRF token."""
    csrf = csrf_token_for(session_id)
    max_age = int(SESSION_ABSOLUTE_LIFETIME.total_seconds())
    common = {"max_age": max_age, "path": "/", "secure": cookies_secure(), "samesite": "lax"}
    response.set_cookie(SESSION_COOKIE, token, httponly=True, **common)
    response.set_cookie(CSRF_COOKIE, csrf, httponly=False, **common)
    return csrf


def clear_session_cookies(response: Response) -> None:
    for name, httponly in ((SESSION_COOKIE, True), (CSRF_COOKIE, False)):
        response.delete_cookie(name, path="/", secure=cookies_secure(), httponly=httponly, samesite="lax")


def _enforce_csrf(request: Request, session_id: str) -> None:
    """Cookie-authenticated writes must prove they come from our web app."""
    if request.method.upper() in SAFE_METHODS:
        return
    reject_foreign_origin(request)
    if not csrf_token_valid(session_id, request.headers.get(CSRF_HEADER)):
        raise _auth_error(status.HTTP_403_FORBIDDEN, "Missing or invalid CSRF token", "CSRF_TOKEN_INVALID")


async def _context_from_api_key(raw_key: str) -> AuthContext:
    info = await db.authenticate_api_key(raw_key)
    if not info:
        raise _auth_error(status.HTTP_401_UNAUTHORIZED, "Invalid, expired or revoked API key", "INVALID_API_KEY")
    return AuthContext(
        org_id=str(info["org_id"]),
        role=str(info["role"]),
        scopes=list(info["scopes"] or ["*"]),
        plan=str(info.get("plan") or "free"),
        auth_method="api_key",
        actor_id=str(info["key_id"]),
    )


async def _context_from_session(request: Request, token: str, *, require_org: bool) -> AuthContext:
    session = await db.get_session_by_token(token)
    if session is None:
        raise _auth_error(status.HTTP_401_UNAUTHORIZED, "Your session has expired. Please sign in again.",
                          "SESSION_EXPIRED")
    _enforce_csrf(request, session.id)

    membership = await db.get_membership(session.active_org_id, session.user_id) if session.active_org_id else None
    if membership is None:
        # Active org unset, or the user was removed from it: fall back to another membership.
        memberships = await db.list_memberships(session.user_id)
        if not memberships:
            if require_org:
                raise _auth_error(status.HTTP_403_FORBIDDEN, "You are not a member of any organization.",
                                  "NO_ORGANIZATION")
            return AuthContext(org_id="", role=NO_ORG_ROLE, scopes=[], plan="free", auth_method="session",
                               actor_id=session.user_id, user_id=session.user_id, session_id=session.id)
        membership = memberships[0]
        await db.set_session_org(session.id, membership.org_id)

    org = await db.get_org(membership.org_id)
    return AuthContext(
        org_id=membership.org_id,
        role=membership.role,
        scopes=["*"],
        plan=str(org["plan"]) if org else "free",
        auth_method="session",
        actor_id=session.user_id,
        user_id=session.user_id,
        session_id=session.id,
    )


async def _resolve(request: Request, *, require_org: bool) -> AuthContext:
    raw_key = _api_key_from(request)
    if raw_key:
        ctx = await _context_from_api_key(raw_key)
    elif token := request.cookies.get(SESSION_COOKIE):
        ctx = await _context_from_session(request, token, require_org=require_org)
    elif is_dev_mode():
        default_org = await db.ensure_default_org()
        ctx = AuthContext(
            org_id=default_org.id or db.DEFAULT_ORG_ID,
            role="admin",
            scopes=["*"],
            plan=default_org.plan,
            auth_method="dev",
            actor_id="anonymous",
        )
    else:
        raise _auth_error(status.HTTP_401_UNAUTHORIZED, "Sign in, or provide an API key (X-API-Key).",
                          "UNAUTHORIZED")
    request.state.auth = ctx
    return ctx


async def get_auth_context(request: Request) -> AuthContext:
    """Who is calling, acting in which organization. Every data route depends on this."""
    return await _resolve(request, require_org=True)


async def get_identity(request: Request) -> AuthContext:
    """Like get_auth_context, but a signed-in user without any organization is allowed
    (role "none", org_id ""). Only for account endpoints: /me, sessions, sign out, switch org."""
    return await _resolve(request, require_org=False)


async def require_session(ctx: AuthContext = Depends(get_identity)) -> AuthContext:
    """Account endpoints act on a signed-in person, which API keys and dev mode are not."""
    if ctx.auth_method != "session" or not ctx.user_id:
        raise _auth_error(status.HTTP_403_FORBIDDEN, "This needs a signed-in user (not an API key or dev mode).",
                          "SESSION_REQUIRED")
    return ctx


def require_permission(permission: str, scope: str | None = None):
    """Route dependency: the caller's role must grant `permission`, and an API key must also hold
    the scope for it (`scope`, or the permission's default: see app.security.permissions)."""
    if permission not in ALL_PERMISSIONS:
        raise ValueError(f"Unknown permission: {permission}")
    needed = scope or scope_for(permission)
    if needed not in SCOPES:
        raise ValueError(f"Unknown scope: {needed}")

    async def _dependency(ctx: AuthContext = Depends(get_auth_context)) -> AuthContext:
        if not has_permission(ctx.role, permission):
            raise _auth_error(
                status.HTTP_403_FORBIDDEN,
                f"Your role ({ctx.role}) does not allow this action ({permission}).",
                "FORBIDDEN",
            )
        if ctx.auth_method == "api_key" and not scopes_allow(ctx.scopes, needed):
            raise _auth_error(
                status.HTTP_403_FORBIDDEN,
                f"This API key doesn't have the \"{needed}\" scope needed for this action.",
                "SCOPE_MISSING",
            )
        return ctx

    return _dependency
