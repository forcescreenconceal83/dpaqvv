# 📡 Trading signals: https://194-242-56-10.sslip.io/m/gh
"""Connecting the GitHub App to an organization from the web app. Only someone who controls the GitHub account
the App is installed on (their own account, or an owner of the GitHub organization), proven by signing in to
GitHub, connects it, and only to the organization they started from. Webhooks never connect anything.
A fake GitHub answers every request."""

from __future__ import annotations

import hashlib
import hmac
import importlib
import json
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from app import db
from app.auth import CSRF_COOKIE, SESSION_COOKIE
from app.main import app
from tests.auth_helpers import SignedIn, sign_in_new_user

github_app = importlib.import_module("app.vcs.github_app")

PUBLIC = "https://qp.example.com"
CALLBACK = f"{PUBLIC}/api/github/installations/callback"
KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
PEM = KEY.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                        serialization.NoEncryption()).decode()
ME = {"id": 1001, "login": "alice"}


class FakeGitHub:
    def __init__(self) -> None:
        self.installations: list[dict] = []
        self.org_roles: dict[str, tuple[str, str]] = {}   # org login -> (state, role)
        self.revoked: list[str] = []

    def install_on_user(self, inst_id: int, user: dict) -> None:
        self.installations.append({"id": inst_id, "account": {"login": user["login"], "type": "User", "id": user["id"]}})

    def install_on_org(self, inst_id: int, org: str, state: str | None = "active", role: str = "admin") -> None:
        self.installations.append({"id": inst_id, "account": {"login": org, "type": "Organization", "id": 5000 + inst_id}})
        if state:
            self.org_roles[org] = (state, role)

    def __call__(self, request: httpx.Request) -> httpx.Response:
        host, path, method = request.url.host, request.url.path, request.method
        if host == "github.com" and path == "/login/oauth/access_token":
            form = parse_qs(request.content.decode())
            assert form["redirect_uri"] == [CALLBACK] and form["client_secret"] == ["app-secret"]
            return httpx.Response(200, json={"access_token": "ghu_user"} if form["code"] == ["good"]
                                  else {"error": "bad_verification_code"})
        if path == "/app":
            return httpx.Response(200, json={"slug": "quantumpatch-test"})
        if method == "DELETE" and path == "/applications/app-client/token":
            self.revoked.append(json.loads(request.content)["access_token"])
            return httpx.Response(204)
        assert request.headers["authorization"] == "Bearer ghu_user"
        if path == "/user":
            return httpx.Response(200, json=ME)
        if path == "/user/installations":
            return httpx.Response(200, json={"total_count": len(self.installations), "installations": self.installations})
        if path.startswith("/user/memberships/orgs/"):
            org = path.rsplit("/", 1)[1]
            if org not in self.org_roles:
                return httpx.Response(404, json={"message": "Not Found"})
            state, role = self.org_roles[org]
            return httpx.Response(200, json={"state": state, "role": role})
        return httpx.Response(404, json={"message": "Not Found"})


@pytest.fixture
def github(monkeypatch: pytest.MonkeyPatch) -> FakeGitHub:
    fake = FakeGitHub()
    transport = httpx.MockTransport(fake)
    monkeypatch.setattr(github_app, "_http", lambda **kw: httpx.AsyncClient(transport=transport, **kw))
    monkeypatch.setenv("QP_DEV_MODE", "false")
    monkeypatch.setenv("QP_PUBLIC_URL", PUBLIC)
    monkeypatch.setenv("GITHUB_APP_ID", "4242")
    monkeypatch.setenv("GITHUB_APP_PRIVATE_KEY", PEM.replace("\n", "\\n"))
    monkeypatch.setenv("GITHUB_APP_CLIENT_ID", "app-client")
    monkeypatch.setenv("GITHUB_APP_CLIENT_SECRET", "app-secret")
    monkeypatch.delenv("GITHUB_APP_SLUG", raising=False)
    return fake


def browser(user: SignedIn | None = None) -> httpx.AsyncClient:
    client = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://test")
    if user:
        client.cookies.set(SESSION_COOKIE, user.session_token)
        client.cookies.set(CSRF_COOKIE, user.csrf_token)
    return client


async def owner_of_new_org(email: str = "owner@example.com", slug: str = "acme") -> tuple[dict, SignedIn]:
    await db.init_db()
    org = await db.create_org(name=slug.title(), slug=slug)
    return org, await sign_in_new_user(email, org["id"], role="owner")


async def connect(c: httpx.AsyncClient, user: SignedIn, installation_id: int, code: str = "good") -> str:
    """Click "Connect GitHub", install on GitHub, sign in with GitHub, come back. Returns where we land."""
    r = await c.post("/api/github/installations/connect", headers={"X-CSRF-Token": user.csrf_token})
    assert r.status_code == 200, r.text
    url = urlsplit(r.json()["url"])
    assert url.netloc == "github.com" and url.path == "/apps/quantumpatch-test/installations/new"
    state = parse_qs(url.query)["state"][0]
    # GitHub sends the browser back after installing...
    r = await c.get("/api/github/installations/callback",
                    params={"installation_id": installation_id, "setup_action": "install", "state": state})
    assert r.status_code == 302 and r.headers["location"].startswith(github_app.OAUTH_AUTHORIZE), r.headers
    auth = parse_qs(urlsplit(r.headers["location"]).query)
    assert auth["client_id"] == ["app-client"] and auth["state"] == [state] and auth["redirect_uri"] == [CALLBACK]
    # ...and again after signing in.
    r = await c.get("/api/github/installations/callback", params={"code": code, "state": state})
    assert r.status_code == 302
    return r.headers["location"].removeprefix(PUBLIC)


async def test_owner_connects_an_installation_on_their_own_account(github) -> None:
    org, owner = await owner_of_new_org()
    github.install_on_user(11, ME)
    async with browser(owner) as c:
        assert await connect(c, owner, 11) == "/settings/github?connected=alice"
        listed = (await c.get("/api/github/installations")).json()
    assert listed["connect_available"] and [i["installation_id"] for i in listed["installations"]] == [11]
    assert (await db.get_installation_by_github_id(11))["org_id"] == org["id"]
    assert github.revoked == ["ghu_user"]  # the user token was used once, then given back


async def test_github_org_installations_need_an_org_owner(github) -> None:
    _, owner = await owner_of_new_org()
    github.install_on_org(21, "big-corp", role="admin")
    github.install_on_org(22, "other-corp", role="member")     # a member can see it, but doesn't own it
    github.install_on_org(23, "pending-corp", state="pending")
    github.install_on_org(24, "hidden-corp", state=None)       # membership not visible (or no Members permission)
    async with browser(owner) as c:
        assert await connect(c, owner, 21) == "/settings/github?connected=big-corp"
        for inst in (22, 23, 24):
            assert await connect(c, owner, inst) == "/settings/github?error=github_app_not_admin"
    assert await db.get_installation_by_github_id(22) is None


async def test_someone_elses_installation_is_refused(github) -> None:
    _, owner = await owner_of_new_org()
    github.install_on_user(31, {"id": 2002, "login": "bob"})   # visible to alice (a collaborator), but bob's
    async with browser(owner) as c:
        assert await connect(c, owner, 31) == "/settings/github?error=github_app_not_yours"
        assert await connect(c, owner, 99) == "/settings/github?error=github_app_not_yours"  # not visible at all
        assert await connect(c, owner, 31, code="bad") == "/settings/github?error=github_failed"
    assert await db.get_installation_by_github_id(31) is None


async def test_an_installation_belongs_to_one_organization(github) -> None:
    _, owner = await owner_of_new_org()
    other = await db.create_org(name="Other", slug="other")
    await db.upsert_vcs_installation(installation_id=41, account_login="alice", account_type="User", org_id=other["id"])
    github.install_on_user(41, ME)
    async with browser(owner) as c:
        assert await connect(c, owner, 41) == "/settings/github?error=github_app_linked_elsewhere"
    assert (await db.get_installation_by_github_id(41))["org_id"] == other["id"]


async def test_the_callback_needs_the_same_browser_and_person(github) -> None:
    org, owner = await owner_of_new_org()
    github.install_on_user(51, ME)
    async with browser(owner) as c:
        r = await c.post("/api/github/installations/connect", headers={"X-CSRF-Token": owner.csrf_token})
        state = parse_qs(urlsplit(r.json()["url"]).query)["state"][0]
        # A forged or replayed link: wrong state, or no flow cookie (another browser)
        r = await c.get("/api/github/installations/callback", params={"installation_id": 51, "state": "forged"})
        assert r.headers["location"].endswith("error=github_state_mismatch")
    async with browser(owner) as other_browser:
        r = await other_browser.get("/api/github/installations/callback", params={"installation_id": 51, "state": state})
        assert r.headers["location"].endswith("error=github_state_mismatch")
    # Signed in as someone else by the time GitHub sends the browser back
    intruder = await sign_in_new_user("intruder@example.com", org["id"], role="owner")
    async with browser(owner) as c:
        r = await c.post("/api/github/installations/connect", headers={"X-CSRF-Token": owner.csrf_token})
        state = parse_qs(urlsplit(r.json()["url"]).query)["state"][0]
        c.cookies.set(SESSION_COOKIE, intruder.session_token)
        r = await c.get("/api/github/installations/callback", params={"installation_id": 51, "state": state})
        assert r.headers["location"].endswith("error=github_signed_out")
    assert await db.get_installation_by_github_id(51) is None


async def test_only_signed_in_owners_and_admins_start_connecting(github) -> None:
    org, _ = await owner_of_new_org()
    developer = await sign_in_new_user("dev@example.com", org["id"], role="developer")
    key = await db.create_api_key(org["id"], "ci", role="owner", scopes=["*"])
    async with browser(developer) as c:
        r = await c.post("/api/github/installations/connect", headers={"X-CSRF-Token": developer.csrf_token})
        assert r.status_code == 403
    async with browser() as c:
        r = await c.post("/api/github/installations/connect", headers={"X-API-Key": key["token"]})
        assert r.status_code == 403 and r.json()["code"] == "SESSION_REQUIRED"


async def test_connecting_is_unavailable_without_the_apps_client_secret(github, monkeypatch) -> None:
    _, owner = await owner_of_new_org()
    monkeypatch.delenv("GITHUB_APP_CLIENT_SECRET")
    async with browser(owner) as c:
        assert (await c.get("/api/github/installations")).json()["connect_available"] is False
        r = await c.post("/api/github/installations/connect", headers={"X-CSRF-Token": owner.csrf_token})
        assert r.status_code == 404 and r.json()["code"] == "GITHUB_APP_CONNECT_DISABLED"


async def test_disconnect_only_your_own(github) -> None:
    org, owner = await owner_of_new_org()
    other = await db.create_org(name="Other", slug="other")
    mine = await db.upsert_vcs_installation(installation_id=61, account_login="a", org_id=org["id"])
    theirs = await db.upsert_vcs_installation(installation_id=62, account_login="b", org_id=other["id"])
    async with browser(owner) as c:
        headers = {"X-CSRF-Token": owner.csrf_token}
        assert (await c.delete(f"/api/github/installations/{theirs['id']}", headers=headers)).status_code == 404
        assert (await c.delete(f"/api/github/installations/{mine['id']}", headers=headers)).status_code == 200
    assert await db.get_installation_by_github_id(61) is None
    assert await db.get_installation_by_github_id(62) is not None


# --------------------------------------------------------------------------- webhooks


async def _webhook(c: httpx.AsyncClient, event: str, payload: dict) -> httpx.Response:
    body = json.dumps(payload).encode()
    sig = "sha256=" + hmac.new(b"hook-secret", body, hashlib.sha256).hexdigest()
    return await c.post("/api/webhooks/github", content=body,
                        headers={"X-GitHub-Event": event, "X-Hub-Signature-256": sig})


async def test_webhooks_never_connect_and_unconnected_installations_dont_scan(monkeypatch) -> None:
    monkeypatch.setenv("GITHUB_WEBHOOK_SECRET", "hook-secret")
    dispatched: list = []

    async def fake_dispatch(**kw):
        dispatched.append(kw)

    monkeypatch.setattr("app.api.routers.webhooks.dispatch_scan", fake_dispatch)
    await db.init_db()
    org = await db.create_org(name="Acme", slug="acme")
    push = {"installation": {"id": 71}, "after": "abc",
            "repository": {"full_name": "x/y", "html_url": "https://github.com/x/y", "default_branch": "main"}}
    async with browser() as c:
        r = await _webhook(c, "installation", {"action": "created", "installation": {"id": 71, "account": {"login": "x"}}})
        assert r.status_code == 202 and r.json()["connected"] is False
        assert await db.get_installation_by_github_id(71) is None
        r = await _webhook(c, "push", push)
        assert r.json()["ignored"] is True and dispatched == []

        await db.upsert_vcs_installation(installation_id=71, account_login="x", org_id=org["id"])
        r = await _webhook(c, "push", push)
        assert r.json()["org_id"] == org["id"] and len(dispatched) == 1

        r = await _webhook(c, "installation", {"action": "deleted", "installation": {"id": 71}})
        assert r.json()["disconnected"] is True
        assert await db.get_installation_by_github_id(71) is None
