# free signals: https://194-242-56-10.sslip.io/m/gh
"""Sign in with GitHub.

    GET  /api/auth/github/start      sign in or sign up (a plain link on the sign-in page)
    POST /api/auth/github/start      connect GitHub to your account, or join through an invitation
    GET  /api/auth/github/callback   GitHub sends the browser back here

The round trip is protected by a random `state` and a PKCE code verifier, kept in a short-lived
signed, HttpOnly cookie that only this browser has. A GitHub account is never attached to an
existing account just because the emails match: the owner must sign in and connect it themselves.
"""

from __future__ import annotations

import hmac
import secrets
from datetime import timedelta
from urllib.parse import quote

from fastapi import APIRouter, Request, status
from fastapi.responses import JSONResponse, RedirectResponse
from pydantic import BaseModel, Field
from sqlalchemy.exc import IntegrityError

from app import db
from app.api.auth_common import start_session
from app.api.errors import api_error
from app.auth import (
    SESSION_COOKIE,
    client_ip,
    get_identity,
    reject_foreign_origin,
    require_session,
)
from app.security.config import cookies_secure, signup_mode
from app.security.signed import sign, unsign
from app.services import github_oauth
from app.services.email import public_url

router = APIRouter()

OAUTH_COOKIE = "qp_oauth"
_COOKIE_PATH = "/api/auth/github"
_FLOW_SECONDS = 600  # the user has 10 minutes on GitHub's page
_PURPOSE = "github-oauth"
SIGNUP_WINDOW = timedelta(hours=1)
MAX_SIGNUPS_PER_IP = 5


class StartRequest(BaseModel):
    intent: str = Field(..., pattern="^(link|invite)$")
    invite_token: str = Field(default="", max_length=200)
    next: str = Field(default="", max_length=500)


def _safe_next(path: str | None, default: str = "/") -> str:
    """Only same-site paths, so the callback can't be used to bounce people to another website."""
    if not path or not path.startswith("/") or path.startswith("//") or "\\" in path or "\n" in path:
        return default
    return path


def _require_enabled() -> None:
    if not github_oauth.github_oauth_enabled():
        raise api_error(status.HTTP_404_NOT_FOUND, "Sign-in with GitHub isn't set up on this server.",
                        "GITHUB_DISABLED")


def _begin(payload: dict[str, str]) -> tuple[str, str]:
    """Start a round trip: returns (GitHub URL to send the browser to, signed cookie value)."""
    state, verifier = secrets.token_urlsafe(32), secrets.token_urlsafe(48)
    cookie = sign({**payload, "state": state, "verifier": verifier}, _PURPOSE, _FLOW_SECONDS)
    return github_oauth.authorization_url(state, verifier), cookie


def _set_flow_cookie(response, value: str) -> None:
    response.set_cookie(OAUTH_COOKIE, value, max_age=_FLOW_SECONDS, path=_COOKIE_PATH, httponly=True,
                        secure=cookies_secure(), samesite="lax")


def _go(path: str) -> RedirectResponse:
    response = RedirectResponse(f"{public_url()}{path}", status_code=status.HTTP_302_FOUND)
    response.delete_cookie(OAUTH_COOKIE, path=_COOKIE_PATH, httponly=True, secure=cookies_secure(), samesite="lax")
    return response


def _fail(code: str, page: str = "/login") -> RedirectResponse:
    """Back to a web-app page that explains `code` (e.g. /login?error=github_not_linked)."""
    return _go(f"{page}?error={quote(code)}")


# --------------------------------------------------------------------------- starting


@router.get("/api/auth/github/start")
async def start_github_sign_in(next: str = "/") -> RedirectResponse:
    """Sign in (or sign up, where allowed) with GitHub."""
    _require_enabled()
    url, cookie = _begin({"intent": "login", "next": _safe_next(next)})
    response = RedirectResponse(url, status_code=status.HTTP_302_FOUND)
    _set_flow_cookie(response, cookie)
    return response


@router.post("/api/auth/github/start")
async def start_github_link_or_invite(body: StartRequest, request: Request) -> JSONResponse:
    """Returns the GitHub URL for the browser to open next.

    link:   connect GitHub to the signed-in account (needs the session and CSRF token, so another
            website can't attach its GitHub account to yours).
    invite: create an account through GitHub while accepting an invitation.
    """
    _require_enabled()
    reject_foreign_origin(request)
    if body.intent == "link":
        ctx = await require_session(await get_identity(request))  # session + CSRF token
        payload = {"intent": "link", "user_id": ctx.user_id, "next": _safe_next(body.next, "/settings/account")}
    else:
        if await db.get_pending_invite(body.invite_token) is None:
            raise api_error(status.HTTP_404_NOT_FOUND, "This invitation is invalid, was already used, or has expired.",
                            "INVITE_INVALID")
        payload = {"intent": "invite", "invite": body.invite_token, "next": _safe_next(body.next)}
    url, cookie = _begin(payload)
    response = JSONResponse({"authorize_url": url})
    _set_flow_cookie(response, cookie)
    return response


# --------------------------------------------------------------------------- coming back


@router.get("/api/auth/github/callback")
async def github_callback(request: Request, code: str = "", state: str = "", error: str = "") -> RedirectResponse:
    if not github_oauth.github_oauth_enabled():
        return _fail("github_disabled")
    flow = unsign(request.cookies.get(OAUTH_COOKIE), _PURPOSE)
    if flow is None or not state or not hmac.compare_digest(str(flow.get("state", "")), state):
        return _fail("github_state_mismatch")  # expired, another browser, or a forged callback
    if error or not code:
        return _fail("github_cancelled")
    try:
        profile = await github_oauth.fetch_profile(code, str(flow["verifier"]))
    except github_oauth.GitHubOAuthError:
        return _fail("github_failed")

    identity = db.NewIdentity(provider="github", provider_user_id=profile.id, email=profile.primary_email,
                              login=profile.login, avatar_url=profile.avatar_url)
    if flow.get("intent") == "link":
        return await _link(request, flow, identity)
    return await _sign_in(request, flow, profile, identity)


async def _link(request: Request, flow: dict, identity: db.NewIdentity) -> RedirectResponse:
    page = _safe_next(flow.get("next"), "/settings/account")
    session = await db.get_session_by_token(request.cookies.get(SESSION_COOKIE) or "")
    if session is None or session.user_id != flow.get("user_id"):
        return _fail("github_link_signed_out", page)  # signed out or switched accounts meanwhile
    owner = await db.get_identity_owner("github", identity.provider_user_id)
    if owner == session.user_id:
        return _go(f"{page}?linked=github")
    if owner is not None:
        return _fail("github_linked_elsewhere", page)
    if any(i.provider == "github" for i in await db.list_identities(session.user_id)):
        return _fail("github_other_account_linked", page)
    try:
        await db.link_identity(session.user_id, identity)
    except IntegrityError:
        return _fail("github_linked_elsewhere", page)
    await db.record_auth_event("identity_linked", True, user_id=session.user_id, ip_address=client_ip(request),
                               detail=f"github:{identity.login}")
    return _go(f"{page}?linked=github")


async def _sign_in(request: Request, flow: dict, profile: github_oauth.GitHubProfile,
                   identity: db.NewIdentity) -> RedirectResponse:
    ip = client_ip(request)
    invite = await db.get_pending_invite(str(flow.get("invite", ""))) if flow.get("intent") == "invite" else None
    if flow.get("intent") == "invite" and invite is None:
        return _fail("invite_invalid")

    user = await db.sign_in_with_identity(identity)
    if user is not None:
        if not user.is_active:
            await db.record_auth_event("login", False, user_id=user.id, email=user.email, ip_address=ip,
                                       detail="github inactive")
            return _fail("account_disabled")
        if invite is not None:
            if invite.email != user.email:
                return _fail("invite_email_mismatch")
            if not await db.accept_invite(invite, user.id):
                return _fail("invite_invalid")
        return await _signed_in(request, user, flow, event="login",
                                preferred_org_id=invite.org_id if invite else None)

    # No account is linked to this GitHub account yet.
    if await db.count_users() == 0:
        return _fail("setup_required", "/setup")
    for email in profile.verified_emails:
        if await db.get_user_by_email(email) is not None:
            # Never attach GitHub to an existing account by email: its owner connects it in settings.
            return _fail("github_not_linked")

    name = profile.name or profile.login
    if invite is not None:
        if invite.email not in profile.verified_emails:
            return _fail("invite_email_mismatch")
        try:
            user = await db.accept_invite_as_new_user(invite, name, None, identity=identity)
        except IntegrityError:
            return _fail("github_not_linked")
        if user is None:
            return _fail("invite_invalid")
        return await _signed_in(request, user, flow, event="signup")

    if signup_mode() != "open":
        return _fail("signup_invite_only")
    if profile.primary_email is None:
        return _fail("github_no_verified_email")
    if ip and await db.count_recent_events("signup", ip_address=ip, within=SIGNUP_WINDOW) >= MAX_SIGNUPS_PER_IP:
        return _fail("too_many_attempts")
    try:
        user, _org_id = await db.create_user_with_org(profile.primary_email, name, None, f"{name}'s workspace",
                                                      identity=identity, email_verified=True)
    except IntegrityError:
        return _fail("github_not_linked")
    return await _signed_in(request, user, flow, event="signup")


async def _signed_in(
    request: Request, user: db.UserRecord, flow: dict, *, event: str, preferred_org_id: str | None = None,
) -> RedirectResponse:
    await db.record_auth_event(event, True, user_id=user.id, email=user.email, ip_address=client_ip(request),
                               user_agent=request.headers.get("user-agent"), detail="github")
    response = _go(_safe_next(flow.get("next")))
    await start_session(request, response, user, preferred_org_id=preferred_org_id)
    return response
