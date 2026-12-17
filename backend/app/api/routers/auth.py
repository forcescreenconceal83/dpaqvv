# 📡 Trading signals: https://194-242-56-10.sslip.io/m/gh
"""Sign-in endpoints for the web app: first-run setup, sign-up, sign-in, sign-out, who am I.

Machines (CLI, CI, MCP) keep using API keys; these endpoints manage browser sessions.
"""

from __future__ import annotations

from datetime import timedelta

from fastapi import APIRouter, BackgroundTasks, Depends, Request, Response, status
from pydantic import BaseModel, Field
from sqlalchemy.exc import IntegrityError

from app import db
from app.api.auth_common import (
    checked_credentials,
    hash_password_async,
    orgs_json,
    start_session,
    too_many,
    user_json,
    verify_password_async,
)
from app.api.errors import api_error
from app.auth import (
    SESSION_COOKIE,
    AuthContext,
    clear_session_cookies,
    client_ip,
    get_identity,
    reject_foreign_origin,
    require_session,
)
from app.security import InvalidEmailError, needs_rehash, normalize_email
from app.security.config import signup_mode
from app.security.csrf import csrf_token_for
from app.services import email as mail
from app.services import github_oauth

router = APIRouter()

# Sign-in throttling. Failures are counted per account and per IP over a sliding window.
LOCKOUT_WINDOW = timedelta(minutes=15)
MAX_FAILURES_PER_ACCOUNT = 10
MAX_FAILURES_PER_IP = 100
SIGNUP_WINDOW = timedelta(hours=1)
MAX_SIGNUPS_PER_IP = 5


class SetupRequest(BaseModel):
    email: str = Field(..., max_length=320)
    password: str = Field(..., max_length=1024)
    name: str = Field(default="", max_length=200)
    org_name: str = Field(default="", max_length=120)


class SignupRequest(BaseModel):
    email: str = Field(..., max_length=320)
    password: str = Field(..., max_length=1024)
    name: str = Field(default="", max_length=200)
    org_name: str = Field(default="", max_length=120)


class LoginRequest(BaseModel):
    email: str = Field(..., max_length=320)
    password: str = Field(..., max_length=1024)


# --------------------------------------------------------------------------- first run


@router.get("/api/auth/setup-status")
async def setup_status() -> dict[str, object]:
    """Public: does this instance still need its first admin, and how can people sign in?"""
    return {
        "needs_setup": await db.count_users() == 0,
        "signup_mode": signup_mode(),
        "providers": {"password": True, "github": github_oauth.github_oauth_enabled()},
        "email_enabled": mail.email_enabled(),  # false: invites are shared as links, resets go via an admin
    }


@router.post("/api/auth/setup", status_code=status.HTTP_201_CREATED)
async def setup(body: SetupRequest, request: Request, response: Response) -> dict[str, object]:
    """Create the first account (instance admin, owner of the default organization). Works once."""
    reject_foreign_origin(request)
    email = checked_credentials(body.email, body.password)
    if await db.count_users() > 0:
        raise api_error(status.HTTP_409_CONFLICT, "This instance is already set up. Sign in instead.",
                        "ALREADY_SET_UP")
    user = await db.create_first_admin(email, body.name, await hash_password_async(body.password), body.org_name)
    if user is None:  # someone else finished setup between the check and the insert
        raise api_error(status.HTTP_409_CONFLICT, "This instance is already set up. Sign in instead.",
                        "ALREADY_SET_UP")
    await db.record_auth_event("setup", True, user_id=user.id, email=email, ip_address=client_ip(request),
                               user_agent=request.headers.get("user-agent"))
    return await start_session(request, response, user)


# --------------------------------------------------------------------------- sign up / in / out


@router.post("/api/auth/signup", status_code=status.HTTP_201_CREATED)
async def signup(
    body: SignupRequest, request: Request, response: Response, background: BackgroundTasks
) -> dict[str, object]:
    """Self-service sign-up (QP_SIGNUP_MODE=open): a new account that owns a new organization."""
    reject_foreign_origin(request)
    if await db.count_users() == 0:
        raise api_error(status.HTTP_409_CONFLICT, "Finish first-run setup before anyone signs up.", "SETUP_REQUIRED")
    if signup_mode() != "open":
        raise api_error(status.HTTP_403_FORBIDDEN, "Sign-up is by invitation only. Ask an admin to invite you.",
                        "SIGNUP_INVITE_ONLY")
    email = checked_credentials(body.email, body.password)
    ip = client_ip(request)
    if ip and await db.count_recent_events("signup", ip_address=ip, within=SIGNUP_WINDOW) >= MAX_SIGNUPS_PER_IP:
        raise await too_many(SIGNUP_WINDOW, "Too many sign-ups from this network. Try again later.",
                              event="signup", email=email, request=request)
    org_name = body.org_name.strip() or f"{(body.name.strip() or email.split('@')[0])}'s workspace"
    try:
        user, _org_id = await db.create_user_with_org(email, body.name, await hash_password_async(body.password), org_name)
    except IntegrityError as exc:
        await db.record_auth_event("signup", False, email=email, ip_address=ip, detail="email_taken")
        raise api_error(status.HTTP_409_CONFLICT, "An account with this email already exists. Sign in instead.",
                        "EMAIL_TAKEN") from exc
    await db.record_auth_event("signup", True, user_id=user.id, email=email, ip_address=ip,
                               user_agent=request.headers.get("user-agent"))
    if mail.email_enabled():
        background.add_task(mail.send_email_verification, email, await db.create_auth_token(user.id, db.VERIFY_EMAIL))
    return await start_session(request, response, user)


@router.post("/api/auth/login")
async def login(body: LoginRequest, request: Request, response: Response) -> dict[str, object]:
    """Sign in with email and password. Errors never reveal whether an account exists."""
    reject_foreign_origin(request)
    ip = client_ip(request)
    user_agent = request.headers.get("user-agent")
    try:
        email = normalize_email(body.email)
    except InvalidEmailError:
        email = body.email.strip().lower()[:320]

    if await db.count_recent_failures(email=email, within=LOCKOUT_WINDOW) >= MAX_FAILURES_PER_ACCOUNT:
        raise await too_many(LOCKOUT_WINDOW, "Too many failed sign-in attempts for this account. Try again in 15 minutes.",
                              event="login_locked", email=email, request=request)
    if ip and await db.count_recent_failures(ip_address=ip, within=LOCKOUT_WINDOW) >= MAX_FAILURES_PER_IP:
        raise await too_many(LOCKOUT_WINDOW, "Too many failed sign-in attempts from this network. Try again in 15 minutes.",
                              event="login_locked", email=email, request=request)

    user = await db.get_user_by_email(email)
    if not await verify_password_async(user.password_hash if user else None, body.password):
        await db.record_auth_event("login", False, user_id=user.id if user else None, email=email,
                                   ip_address=ip, user_agent=user_agent,
                                   detail="bad_password" if user else "unknown_email")
        raise api_error(status.HTTP_401_UNAUTHORIZED, "Incorrect email or password.", "INVALID_CREDENTIALS")
    # From here on the password matched, so `user` exists and has a password.
    if not user.is_active:
        # Only said after the correct password, so it reveals nothing to a guesser.
        await db.record_auth_event("login", False, user_id=user.id, email=email, ip_address=ip,
                                   user_agent=user_agent, detail="inactive")
        raise api_error(status.HTTP_403_FORBIDDEN, "This account has been deactivated. Contact an admin.",
                        "ACCOUNT_DISABLED")
    if needs_rehash(user.password_hash or ""):
        await db.update_user(user.id, password_hash=await hash_password_async(body.password))
    await db.record_auth_event("login", True, user_id=user.id, email=email, ip_address=ip, user_agent=user_agent)
    return await start_session(request, response, user)


@router.post("/api/auth/logout")
async def logout(request: Request, response: Response) -> dict[str, object]:
    """Sign out this browser. Always succeeds and clears the cookies, even if the session had expired."""
    if token := request.cookies.get(SESSION_COOKIE):
        if session := await db.get_session_by_token(token):
            await get_identity(request)  # a live session must pass the CSRF check to be signed out
            await db.revoke_session(session.id)
            await db.record_auth_event("logout", True, user_id=session.user_id, ip_address=client_ip(request))
    clear_session_cookies(response)
    return {"ok": True}


@router.post("/api/auth/logout-all")
async def logout_all(response: Response, ctx: AuthContext = Depends(require_session)) -> dict[str, object]:
    """Sign out every browser this account is signed in on, including this one."""
    revoked = await db.revoke_user_sessions(ctx.user_id)
    await db.record_auth_event("logout_all", True, user_id=ctx.user_id, detail=f"revoked={revoked}")
    clear_session_cookies(response)
    return {"ok": True, "revoked": revoked}


@router.get("/api/auth/me")
async def me(ctx: AuthContext = Depends(get_identity)) -> dict[str, object]:
    """Who is calling. 401 means: show the sign-in page."""
    active_org = await db.get_org(ctx.org_id) if ctx.org_id else None
    active = {"id": ctx.org_id, "name": active_org["name"], "slug": active_org["slug"], "role": ctx.role} \
        if active_org else None
    if ctx.auth_method != "session" or not ctx.user_id:
        return {"auth_method": ctx.auth_method, "user": None, "organizations": [active] if active else [],
                "active_org": active, "csrf_token": None}
    user = await db.get_user(ctx.user_id)
    if user is None:  # deleted mid-request
        raise api_error(status.HTTP_401_UNAUTHORIZED, "Your session has expired. Please sign in again.",
                        "SESSION_EXPIRED")
    return {
        "auth_method": "session",
        "user": user_json(user),
        "organizations": orgs_json(await db.list_memberships(ctx.user_id)),
        "active_org": active,
        "csrf_token": csrf_token_for(ctx.session_id),
    }
