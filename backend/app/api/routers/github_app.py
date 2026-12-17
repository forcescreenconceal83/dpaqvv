"""Connect the GitHub App to an organization, from the web app.

    GET    /api/github/installations              the organization's connected installations (+ setup status)
    POST   /api/github/installations/connect      start: returns the GitHub URL to install or configure the App
    GET    /api/github/installations/callback     GitHub sends the browser back here (Setup URL and Callback URL)
    DELETE /api/github/installations/{id}         disconnect (the App stays installed on GitHub)

The round trip: install (or configure) the App on GitHub -> back here with an installation id -> sign in
to GitHub with the App (proves who you are) -> check that you control the account the App is installed on
(app.vcs.github_app.check_user_controls_installation) -> connect it to the organization you started from.
Nothing is connected on the strength of an installation id or a webhook alone.
"""

from __future__ import annotations

import hmac
import secrets
from urllib.parse import quote

from fastapi import APIRouter, Depends, Request, status
from fastapi.responses import JSONResponse, RedirectResponse

from app import db
from app.api.errors import api_error
from app.auth import (
    SESSION_COOKIE,
    AuthContext,
    client_ip,
    require_permission,
    require_session,
)
from app.security.config import cookies_secure
from app.security.signed import sign, unsign
from app.services.email import public_url
from app.vcs import github_app as gh

router = APIRouter()

FLOW_COOKIE = "qp_ghapp"
_COOKIE_PATH = "/api/github/installations"
_PURPOSE = "github-app-connect"
_FLOW_SECONDS = 900  # installing can take a few minutes on GitHub's pages
_DONE_PAGE = "/settings/github"


def _callback_url() -> str:
    return f"{public_url()}/api/github/installations/callback"


def _set_flow_cookie(response, flow: dict) -> None:
    response.set_cookie(FLOW_COOKIE, sign(flow, _PURPOSE, _FLOW_SECONDS), max_age=_FLOW_SECONDS, path=_COOKIE_PATH,
                        httponly=True, secure=cookies_secure(), samesite="lax")


def _finish(query: str) -> RedirectResponse:
    response = RedirectResponse(f"{public_url()}{_DONE_PAGE}?{query}", status_code=status.HTTP_302_FOUND)
    response.delete_cookie(FLOW_COOKIE, path=_COOKIE_PATH, httponly=True, secure=cookies_secure(), samesite="lax")
    return response


def _fail(code: str) -> RedirectResponse:
    return _finish(f"error={quote(code)}")


def _status() -> dict[str, object]:
    app = gh.GitHubAppProvider()
    return {"app_configured": app.configured, "connect_available": app.configured and gh.app_oauth_configured()}


@router.get("/api/github/installations")
async def list_installations(ctx: AuthContext = Depends(require_permission("org:read"))) -> dict[str, object]:
    return {**_status(), "installations": await db.list_vcs_installations(ctx.org_id)}


@router.post("/api/github/installations/connect")
async def start_connect(
    request: Request,
    ctx: AuthContext = Depends(require_permission("repos:manage")),
) -> JSONResponse:
    """A browser flow, so only for a signed-in person (session + CSRF), never an API key."""
    await require_session(ctx)
    if not _status()["connect_available"]:
        raise api_error(status.HTTP_404_NOT_FOUND, "Connecting GitHub isn't set up on this server (GitHub App id, "
                        "key, client id and client secret are needed).", "GITHUB_APP_CONNECT_DISABLED")
    try:
        slug = await gh.app_slug()
    except gh.GitHubAppError as exc:
        raise api_error(status.HTTP_502_BAD_GATEWAY, str(exc), "GITHUB_APP_AUTH_FAILED") from exc
    state = secrets.token_urlsafe(32)
    response = JSONResponse({"url": f"https://github.com/apps/{quote(slug)}/installations/new?state={state}"})
    _set_flow_cookie(response, {"state": state, "org_id": ctx.org_id, "user_id": ctx.user_id})
    return response


@router.get("/api/github/installations/callback")
async def connect_callback(
    request: Request,
    state: str = "",
    installation_id: str = "",
    setup_action: str = "",
    code: str = "",
    error: str = "",
) -> RedirectResponse:
    flow = unsign(request.cookies.get(FLOW_COOKIE), _PURPOSE)
    if flow is None or not state or not hmac.compare_digest(str(flow.get("state", "")), state):
        return _fail("github_state_mismatch")  # expired, another browser, or a forged link
    if error:
        return _fail("github_cancelled")
    if not gh.app_oauth_configured():
        return _fail("github_app_connect_disabled")

    # The person who started must still be signed in, as the same user, in an organization they can manage.
    session = await db.get_session_by_token(request.cookies.get(SESSION_COOKIE) or "")
    membership = await db.get_membership(str(flow.get("org_id")), session.user_id) if session else None
    if session is None or session.user_id != flow.get("user_id") or membership is None \
            or membership.role not in ("owner", "admin"):
        return _fail("github_signed_out")

    # 1. Back from installing: remember which installation, then sign in to GitHub with the App.
    if installation_id and not code:
        if not installation_id.isdigit():
            return _fail("github_bad_installation")
        response = RedirectResponse(gh.user_authorize_url(state, _callback_url()), status_code=status.HTTP_302_FOUND)
        _set_flow_cookie(response, {**flow, "installation_id": int(installation_id)})
        return response

    # 2. Back from signing in (GitHub may also send both at once when the App asks for sign-in on install).
    chosen = flow.get("installation_id") or (int(installation_id) if installation_id.isdigit() else None)
    if not code or not chosen:
        return _fail("github_cancelled")
    try:
        token = await gh.exchange_user_code(code, _callback_url())
    except gh.GitHubAppError:
        return _fail("github_failed")
    try:
        installation = await gh.check_user_controls_installation(token, int(chosen))
    except gh.InstallationNotAllowed as exc:
        return _fail(exc.code.lower())
    except gh.GitHubAppError:
        return _fail("github_failed")
    finally:
        await gh.revoke_user_token(token)

    org_id = str(flow["org_id"])
    existing = await db.get_installation_by_github_id(int(chosen))
    if existing and existing["org_id"] != org_id:
        return _fail("github_app_linked_elsewhere")
    account = installation.get("account") or {}
    await db.upsert_vcs_installation(installation_id=int(chosen), account_login=str(account.get("login") or ""),
                                     account_type=str(account.get("type") or "Organization"), org_id=org_id)
    await db.record_auth_event("github_app_connected", True, user_id=session.user_id, ip_address=client_ip(request),
                               detail=f"org={org_id} installation={chosen} account={account.get('login')}")
    return _finish(f"connected={quote(str(account.get('login') or ''))}")


@router.delete("/api/github/installations/{row_id}")
async def disconnect(row_id: str, ctx: AuthContext = Depends(require_permission("repos:manage"))) -> dict[str, object]:
    if not await db.remove_vcs_installation(ctx.org_id, row_id):
        raise api_error(status.HTTP_404_NOT_FOUND, "Installation not found", "INSTALLATION_NOT_FOUND")
    await db.record_auth_event("github_app_disconnected", True, user_id=ctx.user_id,
                               detail=f"org={ctx.org_id} row={row_id}")
    return {"ok": True, "id": row_id}
