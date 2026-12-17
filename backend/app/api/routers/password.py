# free signals: https://194-242-56-10.sslip.io/m/gh
"""Forgotten passwords, password changes and email verification."""

from __future__ import annotations

from datetime import timedelta

from fastapi import APIRouter, BackgroundTasks, Depends, Request, status
from pydantic import BaseModel, Field

from app import db
from app.api.auth_common import (
    checked_credentials,
    hash_password_async,
    too_many,
    verify_password_async,
)
from app.api.errors import api_error
from app.auth import AuthContext, client_ip, reject_foreign_origin, require_session
from app.security import InvalidEmailError, normalize_email
from app.services import email as mail

router = APIRouter()

RESET_REQUEST_WINDOW = timedelta(hours=1)
MAX_RESET_EMAILS_PER_ACCOUNT = 3
MAX_RESET_REQUESTS_PER_IP = 20
PASSWORD_CHANGE_WINDOW = timedelta(minutes=15)
MAX_PASSWORD_CHANGE_FAILURES = 5
MAX_VERIFICATION_EMAILS = 3

_INVALID_LINK = "This link is invalid or has expired. Ask for a new one."


class ForgotPasswordRequest(BaseModel):
    email: str = Field(..., max_length=320)


class ResetPasswordRequest(BaseModel):
    token: str = Field(..., min_length=1, max_length=200)
    password: str = Field(..., max_length=1024)


class ChangePasswordRequest(BaseModel):
    current_password: str = Field(default="", max_length=1024)
    new_password: str = Field(..., max_length=1024)


class VerifyEmailRequest(BaseModel):
    token: str = Field(..., min_length=1, max_length=200)


@router.post("/api/auth/password/forgot")
async def forgot_password(
    body: ForgotPasswordRequest, request: Request, background: BackgroundTasks
) -> dict[str, object]:
    """Email a reset link if the account exists. The answer is the same either way, and the
    email is sent after the response, so neither the reply nor its timing reveals accounts."""
    reject_foreign_origin(request)
    reply = {"ok": True, "email_enabled": mail.email_enabled()}
    ip = client_ip(request)
    try:
        email = normalize_email(body.email)
    except InvalidEmailError:
        return reply
    if ip and await db.count_recent_events("password_reset_request", ip_address=ip,
                                           within=RESET_REQUEST_WINDOW) >= MAX_RESET_REQUESTS_PER_IP:
        raise await too_many(RESET_REQUEST_WINDOW, "Too many reset requests from this network. Try again later.",
                             event="password_reset_request_limited", email=email, request=request)
    user = await db.get_user_by_email(email)
    sent_recently = await db.count_recent_events("password_reset_request", success=True, email=email,
                                                 within=RESET_REQUEST_WINDOW)
    will_send = bool(user and user.is_active and mail.email_enabled()
                     and sent_recently < MAX_RESET_EMAILS_PER_ACCOUNT)
    await db.record_auth_event("password_reset_request", will_send, user_id=user.id if user else None,
                               email=email, ip_address=ip, user_agent=request.headers.get("user-agent"))
    if will_send:
        background.add_task(mail.send_password_reset, email, await db.create_auth_token(user.id, db.PASSWORD_RESET))
    return reply


@router.post("/api/auth/password/reset")
async def reset_password(body: ResetPasswordRequest, request: Request) -> dict[str, object]:
    """Set a new password from an emailed link. Signs the account out everywhere."""
    reject_foreign_origin(request)
    user_id = await db.peek_auth_token(body.token, db.PASSWORD_RESET)
    user = await db.get_user(user_id) if user_id else None
    if user is None or not user.is_active:
        raise api_error(status.HTTP_400_BAD_REQUEST, _INVALID_LINK, "INVALID_TOKEN")
    checked_credentials(user.email, body.password)  # a weak password doesn't use up the link
    if await db.consume_auth_token(body.token, db.PASSWORD_RESET) != user.id:
        raise api_error(status.HTTP_400_BAD_REQUEST, _INVALID_LINK, "INVALID_TOKEN")
    await db.update_user(user.id, password_hash=await hash_password_async(body.password))
    if not user.email_verified:
        await db.mark_email_verified(user.id)  # the link reached their inbox
    revoked = await db.revoke_user_sessions(user.id)
    await db.record_auth_event("password_reset", True, user_id=user.id, email=user.email,
                               ip_address=client_ip(request), detail=f"sessions_revoked={revoked}")
    return {"ok": True}


@router.post("/api/auth/password/change")
async def change_password(
    body: ChangePasswordRequest, request: Request, ctx: AuthContext = Depends(require_session)
) -> dict[str, object]:
    """Change your password (needs the current one). Your other browsers are signed out."""
    user = await db.get_user(ctx.user_id)
    if user is None:
        raise api_error(status.HTTP_401_UNAUTHORIZED, "Your session has expired. Please sign in again.",
                        "SESSION_EXPIRED")
    if user.has_password:
        failures = await db.count_recent_events("password_change", success=False, email=user.email,
                                                within=PASSWORD_CHANGE_WINDOW)
        if failures >= MAX_PASSWORD_CHANGE_FAILURES:
            raise await too_many(PASSWORD_CHANGE_WINDOW, "Too many wrong passwords. Try again in 15 minutes.",
                                 event="password_change_locked", email=user.email, request=request)
        if not await verify_password_async(user.password_hash, body.current_password):
            await db.record_auth_event("password_change", False, user_id=user.id, email=user.email,
                                       ip_address=client_ip(request), detail="wrong_current_password")
            raise api_error(status.HTTP_400_BAD_REQUEST, "Your current password is incorrect.", "WRONG_PASSWORD")
    checked_credentials(user.email, body.new_password)
    await db.update_user(user.id, password_hash=await hash_password_async(body.new_password))
    revoked = await db.revoke_user_sessions(user.id, except_session_id=ctx.session_id)
    await db.record_auth_event("password_change", True, user_id=user.id, email=user.email,
                               ip_address=client_ip(request), detail=f"other_sessions_revoked={revoked}")
    return {"ok": True, "other_sessions_revoked": revoked}


@router.post("/api/auth/verify-email")
async def verify_email(body: VerifyEmailRequest, request: Request) -> dict[str, object]:
    """Confirm an email address from the emailed link."""
    reject_foreign_origin(request)
    user_id = await db.consume_auth_token(body.token, db.VERIFY_EMAIL)
    if user_id is None:
        raise api_error(status.HTTP_400_BAD_REQUEST, _INVALID_LINK, "INVALID_TOKEN")
    await db.mark_email_verified(user_id)
    await db.record_auth_event("email_verified", True, user_id=user_id, ip_address=client_ip(request))
    return {"ok": True}


@router.post("/api/auth/verify-email/resend")
async def resend_verification(
    request: Request, background: BackgroundTasks, ctx: AuthContext = Depends(require_session)
) -> dict[str, object]:
    """Send the confirmation email again (a few times an hour at most)."""
    user = await db.get_user(ctx.user_id)
    if user is None or user.email_verified:
        return {"sent": False, "already_verified": bool(user and user.email_verified)}
    if not mail.email_enabled():
        raise api_error(status.HTTP_409_CONFLICT, "Email isn't set up on this server. Ask an admin.",
                        "EMAIL_DISABLED")
    sent = await db.count_recent_events("verify_email_sent", email=user.email, within=RESET_REQUEST_WINDOW)
    if sent >= MAX_VERIFICATION_EMAILS:
        raise await too_many(RESET_REQUEST_WINDOW, "Confirmation emails were already sent. Check your inbox.",
                             event="verify_email_limited", email=user.email, request=request)
    await db.record_auth_event("verify_email_sent", True, user_id=user.id, email=user.email,
                               ip_address=client_ip(request))
    background.add_task(mail.send_email_verification, user.email,
                        await db.create_auth_token(user.id, db.VERIFY_EMAIL))
    return {"sent": True, "already_verified": False}
