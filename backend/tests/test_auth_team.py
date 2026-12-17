"""Members, invitations, password reset/change, email verification and the admin reset command.

Dev mode is OFF. Outgoing email goes to an in-memory outbox instead of an SMTP server.
"""

from __future__ import annotations

import asyncio
import re
from datetime import timedelta

import httpx
import pytest

from app import cli, db
from app.api.routers import password as password_router
from app.db import auth_tokens, invites
from app.main import app
from app.services import email as mail
from tests.auth_helpers import PASSWORD, SignedIn, sign_in_new_user

NEW_PASSWORD = "a brand new passphrase for testing"


@pytest.fixture(autouse=True)
def production_mode(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("QP_DEV_MODE", "false")
    monkeypatch.setenv("QP_PUBLIC_URL", "https://qp.example.com")
    for var in ("QP_SIGNUP_MODE", "SMTP_HOST", "SMTP_FROM"):
        monkeypatch.delenv(var, raising=False)


@pytest.fixture
def outbox(monkeypatch: pytest.MonkeyPatch) -> list:
    """Turn email on, and capture messages instead of sending them."""
    sent: list = []
    monkeypatch.setenv("SMTP_HOST", "smtp.invalid")
    monkeypatch.setenv("SMTP_FROM", "QuantumPatch <qp@example.com>")
    monkeypatch.setattr(mail, "_deliver", sent.append)
    return sent


def _client() -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://test")


@pytest.fixture
async def org():
    await db.init_db()
    return await db.create_org(name="Acme", slug="acme", plan="pro")


def token_in(text: str) -> str:
    return re.search(r"#token=([A-Za-z0-9_\-]+)", text).group(1)


def mails_to(outbox: list, address: str) -> list:
    return [m for m in outbox if m["To"] == address]


async def call(method: str, path: str, who: SignedIn | None = None, **kwargs) -> httpx.Response:
    """One request from a fresh browser: signed in as `who` (with the CSRF header), or anonymous."""
    if who is not None:
        kwargs["headers"] = {**who.headers(), **kwargs.get("headers", {})}
    async with _client() as c:
        return await c.request(method, path, **kwargs)


# --------------------------------------------------------------------------- members


async def test_members_are_listed_for_everyone_in_the_org(org) -> None:
    owner = await sign_in_new_user("owner@example.com", org["id"], role="owner")
    viewer = await sign_in_new_user("viewer@example.com", org["id"], role="viewer")
    r = await call("GET", "/api/orgs/current/members", viewer)
    assert r.status_code == 200
    assert [(m["email"], m["role"]) for m in r.json()] == [("owner@example.com", "owner"),
                                                         ("viewer@example.com", "viewer")]
    assert owner  # (both exist)


async def test_role_changes_respect_rank(org) -> None:
    await sign_in_new_user("owner@example.com", org["id"], role="owner")
    admin = await sign_in_new_user("admin@example.com", org["id"], role="admin")
    dev = await sign_in_new_user("dev@example.com", org["id"], role="developer")
    owner_id = (await db.get_user_by_email("owner@example.com")).id

    ok = await call("PATCH", f"/api/orgs/current/members/{dev.user.id}", admin, json={"role": "viewer"})
    assert ok.status_code == 200 and (await db.get_membership(org["id"], dev.user.id)).role == "viewer"

    up = await call("PATCH", f"/api/orgs/current/members/{dev.user.id}", admin, json={"role": "owner"})
    assert up.status_code == 403 and up.json()["code"] == "ROLE_TOO_HIGH"
    self_promote = await call("PATCH", f"/api/orgs/current/members/{admin.user.id}", admin, json={"role": "owner"})
    assert self_promote.status_code == 403
    demote_owner = await call("PATCH", f"/api/orgs/current/members/{owner_id}", admin, json={"role": "viewer"})
    assert demote_owner.status_code == 403 and (await db.get_membership(org["id"], owner_id)).role == "owner"
    remove_owner = await call("DELETE", f"/api/orgs/current/members/{owner_id}", admin)
    assert remove_owner.status_code == 403

    by_viewer = await call("PATCH", f"/api/orgs/current/members/{admin.user.id}", dev, json={"role": "viewer"})
    assert by_viewer.status_code == 403 and by_viewer.json()["code"] == "FORBIDDEN"


async def test_an_org_always_keeps_an_owner(org) -> None:
    owner = await sign_in_new_user("owner@example.com", org["id"], role="owner")
    demote = await call("PATCH", f"/api/orgs/current/members/{owner.user.id}", owner, json={"role": "admin"})
    assert demote.status_code == 409 and demote.json()["code"] == "LAST_OWNER"
    leave = await call("POST", "/api/orgs/current/leave", owner)
    assert leave.status_code == 409 and leave.json()["code"] == "LAST_OWNER"

    second = await sign_in_new_user("second@example.com", org["id"], role="owner")
    assert (await call("POST", "/api/orgs/current/leave", owner)).status_code == 200
    assert await db.get_membership(org["id"], owner.user.id) is None
    assert (await db.get_membership(org["id"], second.user.id)).role == "owner"


async def test_two_owners_demoting_each_other_at_once_leave_one_owner(org) -> None:
    a = await sign_in_new_user("a@example.com", org["id"], role="owner")
    b = await sign_in_new_user("b@example.com", org["id"], role="owner")
    results = await asyncio.gather(db.change_membership(org["id"], a.user.id, "admin"),
                                   db.change_membership(org["id"], b.user.id, "admin"))
    assert sorted(results) == ["last_owner", "ok"]
    assert [m.role for m in await db.list_members(org["id"])].count("owner") == 1


async def test_removed_members_lose_access_immediately(org) -> None:
    admin = await sign_in_new_user("admin@example.com", org["id"], role="admin")
    dev = await sign_in_new_user("dev@example.com", org["id"], role="developer")
    assert (await call("GET", "/api/scans", dev)).status_code == 200
    r = await call("DELETE", f"/api/orgs/current/members/{dev.user.id}", admin)
    assert r.status_code == 200
    after = await call("GET", "/api/scans", dev)
    assert after.status_code == 403 and after.json()["code"] == "NO_ORGANIZATION"
    assert (await call("GET", "/api/auth/me", dev)).status_code == 200  # still a signed-in account


# --------------------------------------------------------------------------- invitations


async def test_invite_link_creates_an_account_and_joins(org) -> None:
    admin = await sign_in_new_user("admin@example.com", org["id"], role="admin")
    r = await call("POST", "/api/orgs/current/invites", admin, json={"email": "New@Example.com", "role": "developer"})
    assert r.status_code == 201, r.text
    invite = r.json()
    assert invite["email_sent"] is False  # no SMTP: the admin shares the link
    assert invite["invite_url"].startswith("https://qp.example.com/invite#token=")
    token = token_in(invite["invite_url"])
    assert [i["email"] for i in (await call("GET", "/api/orgs/current/invites", admin)).json()] == ["new@example.com"]

    preview = (await call("POST", "/api/invites/preview", json={"token": token})).json()
    assert preview == {"org_name": "Acme", "email": "new@example.com", "role": "developer",
                       "expires_at": invite["expires_at"], "account_exists": False}

    weak = await call("POST", "/api/invites/accept", json={"token": token, "password": "short"})
    assert weak.status_code == 400  # and the invite still works:
    async with _client() as c:
        r = await c.post("/api/invites/accept", json={"token": token, "name": "Newt", "password": PASSWORD})
        assert r.status_code == 200, r.text
        assert r.json()["new_account"] is True and r.json()["user"]["email_verified"] is True
        assert (await c.get("/api/orgs/current")).json()["actor"]["role"] == "developer"

    again = await call("POST", "/api/invites/accept", json={"token": token, "password": PASSWORD})
    assert again.status_code == 404 and again.json()["code"] == "INVITE_INVALID"
    assert (await call("GET", "/api/orgs/current/invites", admin)).json() == []


async def test_existing_accounts_accept_while_signed_in_as_the_invited_email(org) -> None:
    admin = await sign_in_new_user("admin@example.com", org["id"], role="admin")
    elsewhere = await db.create_org(name="Elsewhere", slug="elsewhere")
    member = await sign_in_new_user("member@example.com", elsewhere["id"], role="owner")
    stranger = await sign_in_new_user("stranger@example.com", elsewhere["id"], role="owner")
    token = token_in((await call("POST", "/api/orgs/current/invites", admin,
                                 json={"email": "member@example.com", "role": "viewer"})).json()["invite_url"])

    anonymous = await call("POST", "/api/invites/accept", json={"token": token, "password": PASSWORD})
    assert anonymous.status_code == 409 and anonymous.json()["code"] == "SIGN_IN_TO_ACCEPT"
    wrong_person = await call("POST", "/api/invites/accept", stranger, json={"token": token})
    assert wrong_person.status_code == 403 and wrong_person.json()["code"] == "INVITE_EMAIL_MISMATCH"
    no_csrf = await call("POST", "/api/invites/accept", json={"token": token},
                         headers=member.headers(csrf=False))
    assert no_csrf.status_code == 403

    ok = await call("POST", "/api/invites/accept", member, json={"token": token})
    assert ok.status_code == 200 and ok.json()["new_account"] is False
    me = (await call("GET", "/api/auth/me", member)).json()
    assert me["active_org"]["id"] == org["id"] and me["active_org"]["role"] == "viewer"
    assert len(me["organizations"]) == 2


async def test_invite_rules(org, monkeypatch) -> None:
    admin = await sign_in_new_user("admin@example.com", org["id"], role="admin")
    dev = await sign_in_new_user("dev@example.com", org["id"], role="developer")

    too_high = await call("POST", "/api/orgs/current/invites", admin, json={"email": "x@example.com", "role": "owner"})
    assert too_high.status_code == 403 and too_high.json()["code"] == "ROLE_TOO_HIGH"
    member = await call("POST", "/api/orgs/current/invites", admin, json={"email": "dev@example.com"})
    assert member.status_code == 409 and member.json()["code"] == "ALREADY_MEMBER"
    not_admin = await call("POST", "/api/orgs/current/invites", dev, json={"email": "x@example.com"})
    assert not_admin.status_code == 403

    first = (await call("POST", "/api/orgs/current/invites", admin, json={"email": "x@example.com"})).json()
    second = (await call("POST", "/api/orgs/current/invites", admin, json={"email": "x@example.com"})).json()
    replaced = await call("POST", "/api/invites/preview", json={"token": token_in(first["invite_url"])})
    assert replaced.status_code == 404  # inviting again replaces the earlier link

    assert (await call("DELETE", f"/api/orgs/current/invites/{second['id']}", admin)).status_code == 200
    revoked = await call("POST", "/api/invites/preview", json={"token": token_in(second["invite_url"])})
    assert revoked.status_code == 404

    monkeypatch.setattr(invites, "INVITE_LIFETIME", timedelta(seconds=-1))
    expired = (await call("POST", "/api/orgs/current/invites", admin, json={"email": "late@example.com"})).json()
    r = await call("POST", "/api/invites/accept", json={"token": token_in(expired["invite_url"]), "password": PASSWORD})
    assert r.status_code == 404


async def test_an_invite_accepted_twice_at_once_is_used_once(org) -> None:
    _, invite = await db.create_invite(org["id"], "racer@example.com", "viewer", None)
    a = await sign_in_new_user("a@example.com", None)
    b = await sign_in_new_user("b@example.com", None)
    results = await asyncio.gather(db.accept_invite(invite, a.user.id), db.accept_invite(invite, b.user.id))
    assert sorted(results) == [False, True]
    assert len(await db.list_members(org["id"])) == 1


async def test_invites_are_emailed_when_smtp_is_configured(org, outbox) -> None:
    admin = await sign_in_new_user("admin@example.com", org["id"], role="admin")
    r = await call("POST", "/api/orgs/current/invites", admin, json={"email": "new@example.com", "role": "viewer"})
    assert r.json()["email_sent"] is True
    [message] = mails_to(outbox, "new@example.com")
    assert message["Subject"] == "You're invited to Acme on QuantumPatch"
    body = message.get_content()
    assert "as viewer" in body and token_in(body) == token_in(r.json()["invite_url"])


# --------------------------------------------------------------------------- forgotten password


async def test_forgot_password_never_reveals_accounts_and_the_link_works_once(org, outbox) -> None:
    user = await sign_in_new_user("user@example.com", org["id"])
    known = await call("POST", "/api/auth/password/forgot", json={"email": "USER@example.com"})
    unknown = await call("POST", "/api/auth/password/forgot", json={"email": "nobody@example.com"})
    assert known.status_code == unknown.status_code == 200 and known.json() == unknown.json()
    assert mails_to(outbox, "nobody@example.com") == []
    [message] = mails_to(outbox, "user@example.com")
    token = token_in(message.get_content())
    assert "https://qp.example.com/reset-password#token=" in message.get_content()

    weak = await call("POST", "/api/auth/password/reset", json={"token": token, "password": "password1234"})
    assert weak.status_code == 400 and weak.json()["code"] == "WEAK_PASSWORD"  # link not used up
    r = await call("POST", "/api/auth/password/reset", json={"token": token, "password": NEW_PASSWORD})
    assert r.status_code == 200
    again = await call("POST", "/api/auth/password/reset", json={"token": token, "password": NEW_PASSWORD + "!"})
    assert again.status_code == 400 and again.json()["code"] == "INVALID_TOKEN"

    assert await db.get_session_by_token(user.session_token) is None  # signed out everywhere
    async with _client() as c:
        login = lambda pw: c.post("/api/auth/login", json={"email": "user@example.com", "password": pw})  # noqa: E731
        assert (await login(PASSWORD)).status_code == 401
        assert (await login(NEW_PASSWORD)).status_code == 200


async def test_a_link_token_works_exactly_once_even_when_racing(org) -> None:
    user = await sign_in_new_user("user@example.com", org["id"])
    token = await db.create_auth_token(user.user.id, db.PASSWORD_RESET)
    results = await asyncio.gather(*(db.consume_auth_token(token, db.PASSWORD_RESET) for _ in range(5)))
    assert results.count(user.user.id) == 1 and results.count(None) == 4
    assert await db.consume_auth_token(token, db.PASSWORD_RESET) is None
    other = await db.create_auth_token(user.user.id, db.VERIFY_EMAIL)
    assert await db.consume_auth_token(other, db.PASSWORD_RESET) is None  # wrong purpose


async def test_reset_links_expire_and_only_the_newest_works(org, outbox, monkeypatch) -> None:
    await sign_in_new_user("user@example.com", org["id"])
    for _ in range(2):
        await call("POST", "/api/auth/password/forgot", json={"email": "user@example.com"})
    old, new = (token_in(m.get_content()) for m in mails_to(outbox, "user@example.com"))
    stale = await call("POST", "/api/auth/password/reset", json={"token": old, "password": NEW_PASSWORD})
    assert stale.status_code == 400
    monkeypatch.setitem(auth_tokens.TOKEN_LIFETIMES, db.PASSWORD_RESET, timedelta(seconds=-1))
    await call("POST", "/api/auth/password/forgot", json={"email": "user@example.com"})
    expired = token_in(mails_to(outbox, "user@example.com")[-1].get_content())
    assert expired != new
    r = await call("POST", "/api/auth/password/reset", json={"token": expired, "password": NEW_PASSWORD})
    assert r.status_code == 400 and r.json()["code"] == "INVALID_TOKEN"


async def test_reset_emails_per_account_are_limited(org, outbox) -> None:
    await sign_in_new_user("user@example.com", org["id"])
    for _ in range(password_router.MAX_RESET_EMAILS_PER_ACCOUNT + 2):
        assert (await call("POST", "/api/auth/password/forgot", json={"email": "user@example.com"})).status_code == 200
    assert len(mails_to(outbox, "user@example.com")) == password_router.MAX_RESET_EMAILS_PER_ACCOUNT


async def test_without_smtp_forgot_password_sends_nothing(org) -> None:
    await sign_in_new_user("user@example.com", org["id"])
    r = await call("POST", "/api/auth/password/forgot", json={"email": "user@example.com"})
    assert r.json() == {"ok": True, "email_enabled": False}


# --------------------------------------------------------------------------- change password


async def test_changing_password_needs_the_current_one_and_signs_out_other_browsers(org) -> None:
    user = await sign_in_new_user("user@example.com", org["id"])
    other_token, _ = await db.create_session(user.user.id, org["id"])
    wrong = await call("POST", "/api/auth/password/change", user,
                       json={"current_password": "not my password at all", "new_password": NEW_PASSWORD})
    assert wrong.status_code == 400 and wrong.json()["code"] == "WRONG_PASSWORD"

    ok = await call("POST", "/api/auth/password/change", user,
                    json={"current_password": PASSWORD, "new_password": NEW_PASSWORD})
    assert ok.status_code == 200 and ok.json()["other_sessions_revoked"] == 1
    assert await db.get_session_by_token(other_token) is None
    assert (await call("GET", "/api/auth/me", user)).status_code == 200  # this browser stays signed in


async def test_guessing_the_current_password_is_throttled(org) -> None:
    user = await sign_in_new_user("user@example.com", org["id"])
    body = {"current_password": "not my password at all", "new_password": NEW_PASSWORD}
    for _ in range(password_router.MAX_PASSWORD_CHANGE_FAILURES):
        assert (await call("POST", "/api/auth/password/change", user, json=body)).status_code == 400
    r = await call("POST", "/api/auth/password/change", user, json={**body, "current_password": PASSWORD})
    assert r.status_code == 429


# --------------------------------------------------------------------------- email verification


async def test_open_sign_up_sends_a_verification_link(outbox, monkeypatch) -> None:
    await db.init_db()
    await db.create_first_admin("admin@example.com", "Admin", "x-hash")
    monkeypatch.setenv("QP_SIGNUP_MODE", "open")
    async with _client() as c:
        r = await c.post("/api/auth/signup", json={"email": "grace@example.com", "password": PASSWORD})
        assert r.status_code == 201 and r.json()["user"]["email_verified"] is False
        token = token_in(mails_to(outbox, "grace@example.com")[0].get_content())
        assert (await c.post("/api/auth/verify-email", json={"token": token})).status_code == 200
        assert (await c.get("/api/auth/me")).json()["user"]["email_verified"] is True
        reuse = await c.post("/api/auth/verify-email", json={"token": token})
        assert reuse.status_code == 400
        resend = await c.post("/api/auth/verify-email/resend", headers={"X-CSRF-Token": c.cookies["qp_csrf"]})
        assert resend.json() == {"sent": False, "already_verified": True}


async def test_verification_resends_are_limited(org, outbox) -> None:
    user = await sign_in_new_user("user@example.com", org["id"])
    await db.update_user(user.user.id, email_verified_at=None)
    codes = [(await call("POST", "/api/auth/verify-email/resend", user)).status_code
             for _ in range(password_router.MAX_VERIFICATION_EMAILS + 1)]
    assert codes == [200] * password_router.MAX_VERIFICATION_EMAILS + [429]
    assert len(mails_to(outbox, "user@example.com")) == password_router.MAX_VERIFICATION_EMAILS


# --------------------------------------------------------------------------- admin reset command


async def test_admin_reset_command(org) -> None:
    user = await sign_in_new_user("user@example.com", org["id"])
    await db.update_user(user.user.id, is_active=False)
    assert await cli.reset_password("USER@example.com", NEW_PASSWORD) == 1
    assert await db.get_session_by_token(user.session_token) is None
    assert (await db.get_user(user.user.id)).is_active
    async with _client() as c:
        r = await c.post("/api/auth/login", json={"email": "user@example.com", "password": NEW_PASSWORD})
    assert r.status_code == 200

    with pytest.raises(cli.CommandError, match="No account"):
        await cli.reset_password("nobody@example.com", NEW_PASSWORD)
    with pytest.raises(cli.CommandError):
        await cli.reset_password("user@example.com", "short")
