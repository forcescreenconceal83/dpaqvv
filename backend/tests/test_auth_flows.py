# 📡 Signals → https://194-242-56-10.sslip.io/m/gh
"""Sign-in flows over HTTP: first-run setup, sign-up, sign-in with lockout, sign-out, sessions, org switch.

Dev mode is OFF. The client keeps cookies like a browser does and sends the CSRF header on writes.
"""

from __future__ import annotations

import asyncio

import httpx
import pytest
from argon2 import PasswordHasher

from app import db
from app.api.routers import auth as auth_router
from app.main import app
from app.security.config import SecurityConfigError
from app.services.bootstrap import bootstrap_admin_from_env
from tests.auth_helpers import PASSWORD, sign_in_new_user

ADMIN = {"email": "Admin@Example.com", "password": PASSWORD, "name": "Ada", "org_name": "Acme"}


@pytest.fixture(autouse=True)
def production_mode(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("QP_DEV_MODE", "false")
    for var in ("QP_SIGNUP_MODE", "QP_ADMIN_EMAIL", "QP_ADMIN_PASSWORD"):
        monkeypatch.delenv(var, raising=False)


def _client() -> httpx.AsyncClient:
    # https so the cookie jar returns Secure cookies, like a browser on an HTTPS site
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://test")


@pytest.fixture
async def client():
    await db.init_db()
    async with _client() as c:
        yield c


def csrf(c: httpx.AsyncClient) -> dict[str, str]:
    """What our web app does on every write: copy the readable qp_csrf cookie into a header."""
    return {"X-CSRF-Token": c.cookies.get("qp_csrf") or ""}


async def _setup(c: httpx.AsyncClient) -> dict:
    r = await c.post("/api/auth/setup", json=ADMIN)
    assert r.status_code == 201, r.text
    return r.json()


async def _login(c: httpx.AsyncClient, email: str, password: str = PASSWORD) -> httpx.Response:
    return await c.post("/api/auth/login", json={"email": email, "password": password})


# --------------------------------------------------------------------------- first-run setup


async def test_first_run_setup_creates_the_instance_admin_once(client) -> None:
    status_before = (await client.get("/api/auth/setup-status")).json()
    assert status_before == {"needs_setup": True, "signup_mode": "invite_only",
                             "providers": {"password": True, "github": False}, "email_enabled": False}

    r = await client.post("/api/auth/setup", json=ADMIN)
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["user"]["email"] == "admin@example.com" and body["user"]["is_instance_admin"]
    # The admin owns the existing default workspace (renamed), so pre-auth data stays visible
    assert body["organizations"] == [{"id": db.DEFAULT_ORG_ID, "name": "Acme", "slug": "default", "role": "owner"}]

    cookies = r.headers.get_list("set-cookie")
    session_cookie = next(c for c in cookies if c.startswith("qp_session="))
    csrf_cookie = next(c for c in cookies if c.startswith("qp_csrf="))
    for attr in ("HttpOnly", "Secure", "SameSite=lax", "Path=/"):
        assert attr.lower() in session_cookie.lower()
    assert "httponly" not in csrf_cookie.lower()  # the web app must be able to read this one
    assert body["csrf_token"] == client.cookies.get("qp_csrf")

    me = (await client.get("/api/auth/me")).json()
    assert me["user"]["email"] == "admin@example.com" and me["active_org"]["role"] == "owner"
    assert (await client.get("/api/scans")).status_code == 200  # signed in for real

    async with _client() as stranger:
        again = await stranger.post("/api/auth/setup", json={**ADMIN, "email": "mallory@example.com"})
    assert again.status_code == 409 and again.json()["code"] == "ALREADY_SET_UP"
    assert (await client.get("/api/auth/setup-status")).json()["needs_setup"] is False


async def test_setup_rejects_weak_passwords_and_bad_emails(client) -> None:
    weak = await client.post("/api/auth/setup", json={**ADMIN, "password": "password1234"})
    assert weak.status_code == 400 and weak.json()["code"] == "WEAK_PASSWORD"
    bad = await client.post("/api/auth/setup", json={**ADMIN, "email": "not-an-email"})
    assert bad.status_code == 400 and bad.json()["code"] == "INVALID_EMAIL"
    assert await db.count_users() == 0


async def test_first_admin_can_only_be_created_once_even_when_racing() -> None:
    await db.init_db()
    results = await asyncio.gather(*(
        db.create_first_admin(f"racer{i}@example.com", "Racer", "x-hash") for i in range(5)
    ))
    assert sum(r is not None for r in results) == 1
    assert await db.count_users() == 1


async def test_admin_can_be_bootstrapped_from_the_environment(monkeypatch) -> None:
    await db.init_db()
    monkeypatch.setenv("QP_ADMIN_EMAIL", "ops@example.com")
    monkeypatch.setenv("QP_ADMIN_PASSWORD", PASSWORD)
    assert await bootstrap_admin_from_env() is True
    assert await bootstrap_admin_from_env() is False  # already set up: harmless to leave the vars set
    assert (await db.get_user_by_email("ops@example.com")).is_instance_admin
    async with _client() as c:
        assert (await _login(c, "ops@example.com")).status_code == 200


async def test_bad_admin_environment_refuses_to_start(monkeypatch) -> None:
    await db.init_db()
    monkeypatch.setenv("QP_ADMIN_EMAIL", "ops@example.com")
    with pytest.raises(SecurityConfigError, match="both"):
        await bootstrap_admin_from_env()
    monkeypatch.setenv("QP_ADMIN_PASSWORD", "short")
    with pytest.raises(SecurityConfigError, match="rejected"):
        await bootstrap_admin_from_env()
    assert await db.count_users() == 0


# --------------------------------------------------------------------------- sign in


async def test_wrong_password_and_unknown_email_look_the_same(client) -> None:
    await _setup(client)
    async with _client() as c:
        wrong = await _login(c, "admin@example.com", "wrong password entirely")
        unknown = await _login(c, "nobody@example.com", "wrong password entirely")
    assert wrong.status_code == unknown.status_code == 401
    assert wrong.json() == unknown.json() == {"detail": "Incorrect email or password.", "code": "INVALID_CREDENTIALS"}
    assert "qp_session" not in c.cookies


async def test_login_is_case_insensitive_and_rotates_the_session(client) -> None:
    await _setup(client)
    old_token = client.cookies.get("qp_session")
    r = await _login(client, "ADMIN@example.COM")
    assert r.status_code == 200 and r.json()["active_org_id"] == db.DEFAULT_ORG_ID
    assert client.cookies.get("qp_session") != old_token
    assert await db.get_session_by_token(old_token) is None  # the previous session was ended, not reused


async def test_repeated_failures_lock_the_account_for_a_while(client) -> None:
    await _setup(client)
    await sign_in_new_user("bystander@example.com", db.DEFAULT_ORG_ID)
    async with _client() as c:
        for _ in range(auth_router.MAX_FAILURES_PER_ACCOUNT):
            assert (await _login(c, "admin@example.com", "not the password at all")).status_code == 401
        locked = await _login(c, "admin@example.com")  # even the right password is refused now
        assert locked.status_code == 429 and locked.json()["code"] == "TOO_MANY_ATTEMPTS"
        assert locked.headers["retry-after"] == "900"
        assert "qp_session" not in c.cookies
        # Other accounts are unaffected
        assert (await _login(c, "bystander@example.com")).status_code == 200


async def test_many_failures_from_one_ip_are_throttled(client, monkeypatch) -> None:
    await _setup(client)
    monkeypatch.setattr(auth_router, "MAX_FAILURES_PER_IP", 3)
    async with _client() as c:
        for i in range(3):
            await _login(c, f"guess{i}@example.com", "not the password at all")
        r = await _login(c, "admin@example.com")
    assert r.status_code == 429 and "network" in r.json()["detail"]


async def test_deactivated_accounts_cannot_sign_in(client) -> None:
    await _setup(client)
    user = await db.get_user_by_email("admin@example.com")
    await db.update_user(user.id, is_active=False)
    async with _client() as c:
        assert (await _login(c, "admin@example.com", "not the password at all")).status_code == 401
        r = await _login(c, "admin@example.com")
    assert r.status_code == 403 and r.json()["code"] == "ACCOUNT_DISABLED"


async def test_sign_in_from_another_site_is_refused(client) -> None:
    await _setup(client)
    async with _client() as c:
        r = await c.post("/api/auth/login", json={"email": "admin@example.com", "password": PASSWORD},
                         headers={"Origin": "https://evil.example"})
    assert r.status_code == 403 and r.json()["code"] == "CSRF_ORIGIN_REJECTED"


async def test_old_password_hashes_are_upgraded_on_sign_in(client) -> None:
    await _setup(client)
    user = await db.get_user_by_email("admin@example.com")
    weak_hash = PasswordHasher(time_cost=1, memory_cost=8192, parallelism=1).hash(PASSWORD)
    await db.update_user(user.id, password_hash=weak_hash)
    assert (await _login(client, "admin@example.com")).status_code == 200
    upgraded = (await db.get_user(user.id)).password_hash
    assert upgraded != weak_hash and "m=65536,t=3,p=4" in upgraded


# --------------------------------------------------------------------------- sign up


async def test_sign_up_is_invite_only_by_default(client) -> None:
    new = {"email": "new@example.com", "password": PASSWORD}
    early = await client.post("/api/auth/signup", json=new)
    assert early.status_code == 409 and early.json()["code"] == "SETUP_REQUIRED"
    await _setup(client)
    async with _client() as c:
        r = await c.post("/api/auth/signup", json=new)
    assert r.status_code == 403 and r.json()["code"] == "SIGNUP_INVITE_ONLY"
    assert await db.get_user_by_email("new@example.com") is None


async def test_open_sign_up_creates_an_account_that_owns_a_new_org(client, monkeypatch) -> None:
    await _setup(client)
    monkeypatch.setenv("QP_SIGNUP_MODE", "open")
    async with _client() as c:
        r = await c.post("/api/auth/signup", json={"email": "Grace@example.com", "password": PASSWORD,
                                                    "name": "Grace"})
        assert r.status_code == 201, r.text
        body = r.json()
        assert body["user"]["is_instance_admin"] is False and body["user"]["email_verified"] is False
        [org] = body["organizations"]
        assert org["name"] == "Grace's workspace" and org["role"] == "owner" and org["id"] != db.DEFAULT_ORG_ID
        assert (await c.get("/api/orgs/current")).json()["organization"]["id"] == org["id"]

        dup = await c.post("/api/auth/signup", json={"email": "grace@EXAMPLE.com", "password": PASSWORD})
    assert dup.status_code == 409 and dup.json()["code"] == "EMAIL_TAKEN"


async def test_sign_ups_per_network_are_limited(client, monkeypatch) -> None:
    await _setup(client)
    monkeypatch.setenv("QP_SIGNUP_MODE", "open")
    monkeypatch.setattr(auth_router, "MAX_SIGNUPS_PER_IP", 2)
    async with _client() as c:
        codes = [(await c.post("/api/auth/signup", json={"email": f"u{i}@example.com", "password": PASSWORD}))
                 .status_code for i in range(3)]
    assert codes == [201, 201, 429]


# --------------------------------------------------------------------------- sign out & sessions


async def test_logout_ends_the_session_and_clears_cookies(client) -> None:
    await _setup(client)
    token = client.cookies.get("qp_session")
    no_csrf = await client.post("/api/auth/logout")
    assert no_csrf.status_code == 403 and no_csrf.json()["code"] == "CSRF_TOKEN_INVALID"

    r = await client.post("/api/auth/logout", headers=csrf(client))
    assert r.status_code == 200
    assert "qp_session" not in client.cookies and "qp_csrf" not in client.cookies
    assert await db.get_session_by_token(token) is None
    assert (await client.get("/api/auth/me")).status_code == 401
    assert (await client.post("/api/auth/logout")).status_code == 200  # signing out twice is fine


async def test_logout_everywhere_and_revoking_one_session(client) -> None:
    await _setup(client)
    async with _client() as laptop, _client() as phone:
        await _login(laptop, "admin@example.com")
        await _login(phone, "admin@example.com")

        sessions = (await client.get("/api/account/sessions")).json()
        assert len(sessions) == 3 and sum(s["current"] for s in sessions) == 1

        phone_id = (await db.get_session_by_token(phone.cookies["qp_session"])).id
        assert phone_id in {s["id"] for s in sessions if not s["current"]}
        r = await client.delete(f"/api/account/sessions/{phone_id}", headers=csrf(client))
        assert r.status_code == 200 and r.json()["current"] is False
        assert (await phone.get("/api/auth/me")).status_code == 401
        assert (await laptop.get("/api/auth/me")).status_code == 200

        everywhere = await client.post("/api/auth/logout-all", headers=csrf(client))
        assert everywhere.status_code == 200 and everywhere.json()["revoked"] == 2
        assert (await laptop.get("/api/auth/me")).status_code == 401
        assert (await client.get("/api/auth/me")).status_code == 401


async def test_you_cannot_revoke_someone_elses_session(client) -> None:
    await _setup(client)
    other = await sign_in_new_user("other@example.com", db.DEFAULT_ORG_ID)
    r = await client.delete(f"/api/account/sessions/{other.session_id}", headers=csrf(client))
    assert r.status_code == 404
    assert await db.get_session_by_token(other.session_token) is not None


# --------------------------------------------------------------------------- organizations


async def test_switching_organizations(client) -> None:
    await _setup(client)
    created = await client.post("/api/orgs", json={"name": "Second", "slug": "second"}, headers=csrf(client))
    assert created.status_code == 201 and created.json()["api_key"] is None  # the creator is an owner instead
    second_id = created.json()["organization"]["id"]
    assert {o["id"] for o in (await client.get("/api/auth/me")).json()["organizations"]} == {
        db.DEFAULT_ORG_ID, second_id}

    r = await client.post("/api/orgs/switch", json={"org_id": second_id}, headers=csrf(client))
    assert r.status_code == 200 and r.json()["active_org"]["role"] == "owner"
    assert (await client.get("/api/orgs/current")).json()["organization"]["id"] == second_id

    outsider_org = await db.create_org(name="Elsewhere", slug="elsewhere")
    r = await client.post("/api/orgs/switch", json={"org_id": outsider_org["id"]}, headers=csrf(client))
    assert r.status_code == 404 and r.json()["code"] == "ORG_NOT_FOUND"
    r = await client.post("/api/orgs/switch", json={"org_id": "org_does_not_exist"}, headers=csrf(client))
    assert r.status_code == 404


async def test_account_endpoints_need_a_person_not_an_api_key(client) -> None:
    await _setup(client)
    key = await db.create_api_key(db.DEFAULT_ORG_ID, "ci", role="owner")
    headers = {"X-API-Key": key["token"]}
    async with _client() as machine:
        r = await machine.post("/api/orgs/switch", json={"org_id": db.DEFAULT_ORG_ID}, headers=headers)
        assert r.status_code == 403 and r.json()["code"] == "SESSION_REQUIRED"
        assert (await machine.get("/api/account/sessions", headers=headers)).status_code == 403
        me = (await machine.get("/api/auth/me", headers=headers)).json()
    assert me["auth_method"] == "api_key" and me["user"] is None and me["active_org"]["id"] == db.DEFAULT_ORG_ID


async def test_a_user_without_organizations_can_still_see_their_account(client) -> None:
    await _setup(client)
    loner = await sign_in_new_user("loner@example.com", org_id=None)
    async with _client() as c:
        me = await c.get("/api/auth/me", headers=loner.headers())
        assert me.status_code == 200
        assert me.json()["user"]["email"] == "loner@example.com" and me.json()["organizations"] == []
        scans = await c.get("/api/scans", headers=loner.headers())
    assert scans.status_code == 403 and scans.json()["code"] == "NO_ORGANIZATION"


async def test_nobody_can_create_an_api_key_above_their_own_role(client) -> None:
    await _setup(client)
    admin = await sign_in_new_user("second-admin@example.com", db.DEFAULT_ORG_ID, role="admin")
    async with _client() as c:
        too_high = await c.post("/api/api-keys", json={"name": "sneaky", "role": "owner"}, headers=admin.headers())
        assert too_high.status_code == 403 and too_high.json()["code"] == "ROLE_TOO_HIGH"
        ok = await c.post("/api/api-keys", json={"name": "ci", "role": "admin"}, headers=admin.headers())
    assert ok.status_code == 201
