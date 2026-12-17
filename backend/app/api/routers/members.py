# free signals: https://194-242-56-10.sslip.io/m/gh
"""Members of the current organization, and invitations to join it.

Nobody grants or touches a role above their own (see can_grant), and an organization always
keeps at least one owner.
"""

from __future__ import annotations

from fastapi import APIRouter, BackgroundTasks, Depends, Request, Response, status
from pydantic import BaseModel, Field
from sqlalchemy.exc import IntegrityError

from app import db
from app.api.auth_common import checked_credentials, hash_password_async, start_session
from app.api.errors import api_error
from app.auth import (
    SESSION_COOKIE,
    AuthContext,
    client_ip,
    get_identity,
    reject_foreign_origin,
    require_permission,
    require_session,
)
from app.security import InvalidEmailError, normalize_email
from app.security.permissions import ROLES, can_grant
from app.services import email as mail

router = APIRouter()

_ROLE_PATTERN = "^(" + "|".join(ROLES) + ")$"
_INVALID_INVITE = "This invitation is invalid, was already used, or has expired. Ask for a new one."


class ChangeRoleRequest(BaseModel):
    role: str = Field(..., pattern=_ROLE_PATTERN)


class CreateInviteRequest(BaseModel):
    email: str = Field(..., max_length=320)
    role: str = Field(default="developer", pattern=_ROLE_PATTERN)


class InviteTokenRequest(BaseModel):
    token: str = Field(..., min_length=1, max_length=200)


class AcceptInviteRequest(InviteTokenRequest):
    # Only for people without an account yet: they choose a password while accepting
    name: str = Field(default="", max_length=200)
    password: str = Field(default="", max_length=1024)


def _member_json(m: db.MemberRecord) -> dict[str, object]:
    return {"user_id": m.user_id, "email": m.email, "name": m.name, "role": m.role, "is_active": m.is_active,
            "avatar_url": m.avatar_url, "joined_at": m.joined_at}


def _invite_json(i: db.InviteRecord) -> dict[str, object]:
    return {"id": i.id, "email": i.email, "role": i.role, "org_id": i.org_id, "org_name": i.org_name,
            "invited_by_user_id": i.invited_by_user_id, "created_at": i.created_at.isoformat(),
            "expires_at": i.expires_at.isoformat()}


def _role_too_high(ctx: AuthContext, role: str):
    return api_error(status.HTTP_403_FORBIDDEN,
                     f"Your role ({ctx.role}) can't manage {role}s.", "ROLE_TOO_HIGH")


async def _target_membership(ctx: AuthContext, user_id: str) -> db.MembershipRecord:
    target = await db.get_membership(ctx.org_id, user_id)
    if target is None:
        raise api_error(status.HTTP_404_NOT_FOUND, "Member not found", "MEMBER_NOT_FOUND")
    if not can_grant(ctx.role, target.role):
        raise _role_too_high(ctx, target.role)
    return target


def _raise_for(result: str) -> None:
    if result == "not_found":
        raise api_error(status.HTTP_404_NOT_FOUND, "Member not found", "MEMBER_NOT_FOUND")
    if result == "last_owner":
        raise api_error(status.HTTP_409_CONFLICT,
                        "An organization needs at least one owner. Make someone else an owner first.", "LAST_OWNER")


# --------------------------------------------------------------------------- members


@router.get("/api/orgs/current/members")
async def list_members(ctx: AuthContext = Depends(require_permission("org:read"))) -> list[dict[str, object]]:
    return [_member_json(m) for m in await db.list_members(ctx.org_id)]


@router.patch("/api/orgs/current/members/{user_id}")
async def change_member_role(
    user_id: str, body: ChangeRoleRequest, ctx: AuthContext = Depends(require_permission("members:manage"))
) -> dict[str, object]:
    target = await _target_membership(ctx, user_id)
    if not can_grant(ctx.role, body.role):
        raise _role_too_high(ctx, body.role)
    _raise_for(await db.change_membership(ctx.org_id, user_id, body.role))
    await db.record_auth_event("member_role_changed", True, user_id=ctx.user_id,
                               detail=f"org={ctx.org_id} member={user_id} {target.role}->{body.role}")
    return {"ok": True, "user_id": user_id, "role": body.role}


@router.delete("/api/orgs/current/members/{user_id}")
async def remove_member(
    user_id: str, ctx: AuthContext = Depends(require_permission("members:manage"))
) -> dict[str, object]:
    """Remove someone from this organization. Their account stays; they lose access here at once."""
    target = await _target_membership(ctx, user_id)
    _raise_for(await db.change_membership(ctx.org_id, user_id, None))
    await db.record_auth_event("member_removed", True, user_id=ctx.user_id,
                               detail=f"org={ctx.org_id} member={user_id} role={target.role}")
    return {"ok": True, "user_id": user_id}


@router.post("/api/orgs/current/leave")
async def leave_organization(ctx: AuthContext = Depends(require_session)) -> dict[str, object]:
    """Leave the active organization (any role may; the last owner can't)."""
    if not ctx.org_id:
        raise api_error(status.HTTP_403_FORBIDDEN, "You are not a member of any organization.", "NO_ORGANIZATION")
    _raise_for(await db.change_membership(ctx.org_id, ctx.user_id, None))
    await db.record_auth_event("member_left", True, user_id=ctx.user_id, detail=f"org={ctx.org_id}")
    return {"ok": True, "org_id": ctx.org_id}


# --------------------------------------------------------------------------- invitations (admin side)


@router.get("/api/orgs/current/invites")
async def list_invites(ctx: AuthContext = Depends(require_permission("members:manage"))) -> list[dict[str, object]]:
    return [_invite_json(i) for i in await db.list_pending_invites(ctx.org_id)]


@router.post("/api/orgs/current/invites", status_code=status.HTTP_201_CREATED)
async def create_invite(
    body: CreateInviteRequest,
    background: BackgroundTasks,
    ctx: AuthContext = Depends(require_permission("members:manage")),
) -> dict[str, object]:
    """Invite someone by email. The link is emailed if SMTP is set up; it is also returned here
    (once) so an admin can share it another way."""
    try:
        email = normalize_email(body.email)
    except InvalidEmailError as exc:
        raise api_error(status.HTTP_400_BAD_REQUEST, str(exc), "INVALID_EMAIL") from exc
    if not can_grant(ctx.role, body.role):
        raise _role_too_high(ctx, body.role)
    existing = await db.get_user_by_email(email)
    if existing and await db.get_membership(ctx.org_id, existing.id):
        raise api_error(status.HTTP_409_CONFLICT, "That person is already a member.", "ALREADY_MEMBER")

    token, invite = await db.create_invite(ctx.org_id, email, body.role, ctx.user_id)
    inviter = await db.get_user(ctx.user_id) if ctx.user_id else None
    inviter_name = (inviter.name or inviter.email) if inviter else "An admin"
    email_sent = mail.email_enabled()
    if email_sent:
        background.add_task(mail.send_invite, email, invite.org_name, inviter_name, body.role, token)
    await db.record_auth_event("invite_created", True, user_id=ctx.user_id, email=email,
                               detail=f"org={ctx.org_id} role={body.role}")
    return {**_invite_json(invite), "invite_url": mail.link("/invite", token), "email_sent": email_sent}


@router.delete("/api/orgs/current/invites/{invite_id}")
async def revoke_invite(
    invite_id: str, ctx: AuthContext = Depends(require_permission("members:manage"))
) -> dict[str, object]:
    if not await db.revoke_invite(ctx.org_id, invite_id):
        raise api_error(status.HTTP_404_NOT_FOUND, "Invitation not found", "INVITE_NOT_FOUND")
    return {"ok": True, "id": invite_id}


# --------------------------------------------------------------------------- invitations (invitee side)


@router.post("/api/invites/preview")
async def preview_invite(body: InviteTokenRequest) -> dict[str, object]:
    """What an invite link is for, so the page can show "Join Acme as developer". The token
    travels in the body, not the URL, to keep it out of logs."""
    invite = await db.get_pending_invite(body.token)
    if invite is None:
        raise api_error(status.HTTP_404_NOT_FOUND, _INVALID_INVITE, "INVITE_INVALID")
    return {"org_name": invite.org_name, "email": invite.email, "role": invite.role,
            "expires_at": invite.expires_at.isoformat(),
            "account_exists": await db.get_user_by_email(invite.email) is not None}


@router.post("/api/invites/accept")
async def accept_invite(body: AcceptInviteRequest, request: Request, response: Response) -> dict[str, object]:
    """Accept an invitation.

    Signed in: joins with your account (it must be the invited email).
    Not signed in, no account yet: creates the account with the given password and signs in.
    Not signed in, account exists: sign in first, then accept.
    """
    reject_foreign_origin(request)
    invite = await db.get_pending_invite(body.token)
    if invite is None:
        raise api_error(status.HTTP_404_NOT_FOUND, _INVALID_INVITE, "INVITE_INVALID")

    if request.cookies.get(SESSION_COOKIE):
        ctx = await get_identity(request)  # checks the session and CSRF token
        user = await db.get_user(ctx.user_id) if ctx.user_id else None
        if user is None:
            raise api_error(status.HTTP_403_FORBIDDEN, "Sign in to accept this invitation.", "SESSION_REQUIRED")
        if user.email != invite.email:
            raise api_error(status.HTTP_403_FORBIDDEN, f"This invitation is for {invite.email}, but you're signed "
                            f"in as {user.email}.", "INVITE_EMAIL_MISMATCH")
        if not await db.accept_invite(invite, user.id):
            raise api_error(status.HTTP_404_NOT_FOUND, _INVALID_INVITE, "INVITE_INVALID")
        await db.set_session_org(ctx.session_id, invite.org_id)
        await db.record_auth_event("invite_accepted", True, user_id=user.id, email=user.email,
                                   ip_address=client_ip(request), detail=f"org={invite.org_id}")
        return {"ok": True, "org_id": invite.org_id, "new_account": False}

    if await db.get_user_by_email(invite.email) is not None:
        raise api_error(status.HTTP_409_CONFLICT, "You already have an account. Sign in, then open the link again.",
                        "SIGN_IN_TO_ACCEPT")
    checked_credentials(invite.email, body.password)
    try:
        user = await db.accept_invite_as_new_user(invite, body.name, await hash_password_async(body.password))
    except IntegrityError as exc:  # the account was created a moment ago by another request
        raise api_error(status.HTTP_409_CONFLICT, "You already have an account. Sign in, then open the link "
                        "again.", "SIGN_IN_TO_ACCEPT") from exc
    if user is None:
        raise api_error(status.HTTP_404_NOT_FOUND, _INVALID_INVITE, "INVITE_INVALID")
    await db.record_auth_event("invite_accepted", True, user_id=user.id, email=user.email,
                               ip_address=client_ip(request), detail=f"org={invite.org_id} new_account")
    return {**await start_session(request, response, user), "ok": True, "org_id": invite.org_id, "new_account": True}
