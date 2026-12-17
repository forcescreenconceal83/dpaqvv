"""Sign in with GitHub, against a fake GitHub that checks what the real one checks
(client secret, one-time codes, PKCE). Dev mode is OFF.
"""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
import time
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from urllib.parse import parse_qs, urlparse

import httpx
import pytest

try:  # Authlib talks to GitHub through httpx2 when it is installed (it is, via FastAPI), else httpx
    import httpx2 as oauth_http
except ImportError:  # pragma: no cover
    oauth_http = httpx

from app import db
from app.main import app
from app.security import signed
from app.services import github_oauth
from tests.auth_helpers import PASSWORD, sign_in_new_user

PUBLIC = "https://qp.example.com"


@dataclass
class GitHubUser:
    id: int
    login: str
    emails: list[dict] = field(default_factory=list)  # [{"email", "primary", "verified"}]
    name: str = ""


def octocat(uid: int = 1, email: str = "octo@example.com", **kw) -> GitHubUser:
    return GitHubUser(id=uid, login=f"octo{uid}", name=f"Octo {uid}",
                      emails=[{"email": email, "primary": True, "verified": True}], **kw)


class FakeGitHub:
    def __init__(self) -> None:
        self.codes: dict[str, tuple[GitHubUser, str]] = {}  # code -> (user, PKCE challenge)
        self.tokens: dict[str, GitHubUser] = {}

    def approve(self, authorize_url: str, user: GitHubUser) -> str:
        """The person signs in at GitHub and clicks Authorize: GitHub redirects back with a code."""
        q = {k: v[0] for k, v in parse_qs(urlparse(authorize_url).query).items()}
        assert q["client_id"] == "test-client-id" and q["code_challenge_method"] == "S256"
        assert q["redirect_uri"] == f"{PUBLIC}/api/auth/github/callback" and q["scope"] == "read:user user:email"
        code = secrets.token_hex(8)
        self.codes[code] = (user, q["code_challenge"])
        return f"/api/auth/github/callback?code={code}&state={q['state']}"

    def handler(self, request: oauth_http.Request) -> oauth_http.Response:
        if request.url.path == "/login/oauth/access_token":
            form = {k: v[0] for k, v in parse_qs(request.content.decode()).items()}
            creds = form.get("client_id"), form.get("client_secret")
            if request.headers.get("authorization", "").startswith("Basic "):
                creds = tuple(base64.b64decode(request.headers["authorization"][6:]).decode().split(":", 1))
            if creds != ("test-client-id", "test-client-secret"):
                return oauth_http.Response(200, json={"error": "incorrect_client_credentials"})
            found = self.codes.pop(form.get("code", ""), None)  # one-time
            if found is None:
                return oauth_http.Response(200, json={"error": "bad_verification_code"})
            user, challenge = found
            digest = hashlib.sha256(form.get("code_verifier", "").encode()).digest()
            if base64.urlsafe_b64encode(digest).rstrip(b"=").decode() != challenge:
                return oauth_http.Response(200, json={"error": "bad_verification_code"})  # PKCE mismatch
            token = f"gho_{secrets.token_hex(8)}"
            self.tokens[token] = user
            return oauth_http.Response(200, json={"access_token": token, "token_type": "bearer", "scope": "read:user"})
        user = self.tokens.get(request.headers.get("authorization", "").removeprefix("Bearer "))
        if user is None:
            return oauth_http.Response(401, json={"message": "Bad credentials"})
        if request.url.path == "/user":
            return oauth_http.Response(200, json={"id": user.id, "login": user.login, "name": user.name,
                                             "avatar_url": f"https://avatars.example/{user.id}"})
        if request.url.path == "/user/emails":
            return oauth_http.Response(200, json=user.emails)
        return oauth_http.Response(404)


@pytest.fixture(autouse=True)
def production_mode(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("QP_DEV_MODE", "false")
    monkeypatch.setenv("QP_PUBLIC_URL", PUBLIC)
    monkeypatch.setenv("GITHUB_OAUTH_CLIENT_ID", "test-client-id")
    monkeypatch.setenv("GITHUB_OAUTH_CLIENT_SECRET", "test-client-secret")
    for var in ("QP_SIGNUP_MODE", "GITHUB_OAUTH_REDIRECT_URL"):
        monkeypatch.delenv(var, raising=False)


@pytest.fixture
def github(monkeypatch: pytest.MonkeyPatch) -> FakeGitHub:
    fake = FakeGitHub()
    monkeypatch.setattr(github_oauth, "_transport", oauth_http.MockTransport(fake.handler))
    return fake


@pytest.fixture
async def instance():
    """An instance that is set up (its admin exists)."""
    await db.init_db()
    await db.create_first_admin("admin@example.com", "Admin", "x-hash")


def browser() -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://test")


async def github_round_trip(c: httpx.AsyncClient, github: FakeGitHub, user: GitHubUser,
                            start: str = "/api/auth/github/start") -> httpx.Response:
    """Click "Continue with GitHub", approve at GitHub, come back. Returns the callback's response."""
    r = await c.get(start)
    assert r.status_code == 302 and r.headers["location"].startswith(github_oauth.AUTHORIZE_URL)
    return await c.get(github.approve(r.headers["location"], user))


def landed(r: httpx.Response) -> str:
    assert r.status_code == 302, r.text
    return r.headers["location"].removeprefix(PUBLIC)


# --------------------------------------------------------------------------- configuration


async def test_github_is_hidden_unless_configured(monkeypatch) -> None:
    await db.init_db()
    async with browser() as c:
        assert (await c.get("/api/auth/setup-status")).json()["providers"]["github"] is True
        monkeypatch.delenv("GITHUB_OAUTH_CLIENT_SECRET")
        assert (await c.get("/api/auth/setup-status")).json()["providers"]["github"] is False
        r = await c.get("/api/auth/github/start")
    assert r.status_code == 404 and r.json()["code"] == "GITHUB_DISABLED"


# --------------------------------------------------------------------------- signing in and up


async def test_open_sign_up_with_github_then_sign_in_again(instance, github, monkeypatch) -> None:
    monkeypatch.setenv("QP_SIGNUP_MODE", "open")
    octo = octocat()
    async with browser() as c:
        r = await github_round_trip(c, github, octo, "/api/auth/github/start?next=/scans")
        assert landed(r) == "/scans"
        me = (await c.get("/api/auth/me")).json()
    assert me["user"]["email"] == "octo@example.com" and me["user"]["email_verified"] is True
    assert me["user"]["github_login"] == "octo1" and me["user"]["has_password"] is False
    assert me["active_org"]["role"] == "owner" and me["active_org"]["name"] == "Octo 1's workspace"

    async with browser() as c:  # another day, another browser: same account, not a new one
        assert landed(await github_round_trip(c, github, octo)) == "/"
        assert (await c.get("/api/auth/me")).json()["user"]["id"] == me["user"]["id"]
    assert await db.count_users() == 2


async def test_github_sign_up_follows_the_invite_only_rule(instance, github) -> None:
    async with browser() as c:
        r = await github_round_trip(c, github, octocat())
        assert landed(r) == "/login?error=signup_invite_only"
        assert "qp_session" not in c.cookies
    assert await db.get_user_by_email("octo@example.com") is None


async def test_matching_email_never_links_github_to_an_existing_account(instance, github, monkeypatch) -> None:
    monkeypatch.setenv("QP_SIGNUP_MODE", "open")
    victim = await sign_in_new_user("victim@example.com", db.DEFAULT_ORG_ID)
    # Someone's GitHub account lists the victim's address (as a secondary, verified email)
    attacker = GitHubUser(id=66, login="mallory", emails=[
        {"email": "mallory@example.com", "primary": True, "verified": True},
        {"email": "victim@example.com", "primary": False, "verified": True}])
    async with browser() as c:
        r = await github_round_trip(c, github, attacker)
        assert landed(r) == "/login?error=github_not_linked"
        assert "qp_session" not in c.cookies
    assert await db.list_identities(victim.user.id) == []
    assert await db.get_user_by_email("mallory@example.com") is None


async def test_deactivated_accounts_cannot_sign_in_with_github(instance, github, monkeypatch) -> None:
    monkeypatch.setenv("QP_SIGNUP_MODE", "open")
    async with browser() as c:
        await github_round_trip(c, github, octocat())
    user = await db.get_user_by_email("octo@example.com")
    await db.update_user(user.id, is_active=False)
    async with browser() as c:
        assert landed(await github_round_trip(c, github, octocat())) == "/login?error=account_disabled"
        assert "qp_session" not in c.cookies


async def test_the_first_account_must_come_from_setup(github, monkeypatch) -> None:
    await db.init_db()
    monkeypatch.setenv("QP_SIGNUP_MODE", "open")
    async with browser() as c:
        assert landed(await github_round_trip(c, github, octocat())) == "/setup?error=setup_required"
    assert await db.count_users() == 0


# --------------------------------------------------------------------------- the round trip itself


async def test_forged_or_foreign_callbacks_are_refused(instance, github, monkeypatch) -> None:
    monkeypatch.setenv("QP_SIGNUP_MODE", "open")
    async with browser() as victim, browser() as attacker:
        # The attacker starts a flow and approves it with *their* GitHub, then tries to make the
        # victim's browser finish it (login CSRF). The victim's browser has no matching state cookie.
        r = await attacker.get("/api/auth/github/start")
        callback = github.approve(r.headers["location"], octocat(uid=66, email="mallory@example.com"))
        assert landed(await victim.get(callback)) == "/login?error=github_state_mismatch"
        assert "qp_session" not in victim.cookies

        # A state that doesn't match this browser's flow
        r = await victim.get("/api/auth/github/start")
        code = github.approve(r.headers["location"], octocat()).split("code=")[1].split("&")[0]
        wrong_state = await victim.get(f"/api/auth/github/callback?code={code}&state=guess")
        assert landed(wrong_state) == "/login?error=github_state_mismatch"


async def test_the_flow_cookie_cannot_be_altered(instance, github) -> None:
    async with browser() as c:
        r = await c.get("/api/auth/github/start")
        callback = github.approve(r.headers["location"], octocat())
        body, mac = c.cookies["qp_oauth"].split(".")
        data = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
        data["p"]["next"] = "https://evil.example"
        forged = base64.urlsafe_b64encode(json.dumps(data).encode()).rstrip(b"=").decode()
        jar_cookie = next(k for k in c.cookies.jar if k.name == "qp_oauth")
        c.cookies.set("qp_oauth", f"{forged}.{mac}", domain=jar_cookie.domain, path=jar_cookie.path)  # replace it
        assert len([k for k in c.cookies.jar if k.name == "qp_oauth"]) == 1
        assert landed(await c.get(callback)) == "/login?error=github_state_mismatch"


def test_signed_values() -> None:
    value = signed.sign({"a": 1}, "purpose-a", 60)
    assert signed.unsign(value, "purpose-a") == {"a": 1}
    assert signed.unsign(value, "purpose-b") is None  # bound to its purpose
    assert signed.unsign(value[:-2] + "xx", "purpose-a") is None
    assert signed.unsign(signed.sign({"a": 1}, "purpose-a", -1), "purpose-a") is None  # expired
    assert signed.unsign("garbage", "purpose-a") is None and signed.unsign(None, "purpose-a") is None
    assert time.time() > 0


async def test_cancelling_at_github_or_a_bad_code_signs_nobody_in(instance, github) -> None:
    async with browser() as c:
        r = await c.get("/api/auth/github/start")
        state = parse_qs(urlparse(r.headers["location"]).query)["state"][0]
        denied = await c.get(f"/api/auth/github/callback?error=access_denied&state={state}")
        assert landed(denied) == "/login?error=github_cancelled"

        r = await c.get("/api/auth/github/start")
        state = parse_qs(urlparse(r.headers["location"]).query)["state"][0]
        bad = await c.get(f"/api/auth/github/callback?code=not-a-real-code&state={state}")
        assert landed(bad) == "/login?error=github_failed"
        assert "qp_session" not in c.cookies


async def test_a_code_cannot_be_redeemed_with_another_flows_verifier(instance, github, monkeypatch) -> None:
    """PKCE: a stolen code is useless without the verifier kept in the original browser."""
    monkeypatch.setenv("QP_SIGNUP_MODE", "open")
    async with browser() as attacker, browser() as victim:
        r = await victim.get("/api/auth/github/start")
        stolen_code = github.approve(r.headers["location"], octocat()).split("code=")[1].split("&")[0]
        r = await attacker.get("/api/auth/github/start")
        state = parse_qs(urlparse(r.headers["location"]).query)["state"][0]
        result = await attacker.get(f"/api/auth/github/callback?code={stolen_code}&state={state}")
        assert landed(result) == "/login?error=github_failed"


async def test_next_only_allows_paths_on_this_site(instance, github, monkeypatch) -> None:
    monkeypatch.setenv("QP_SIGNUP_MODE", "open")
    for evil in ("//evil.example/x", "https://evil.example", "/\\evil.example"):
        async with browser() as c:
            r = await github_round_trip(c, github, octocat(), f"/api/auth/github/start?next={evil}")
            assert landed(r) == "/"


# --------------------------------------------------------------------------- connecting GitHub to an account


async def _link(c: httpx.AsyncClient, github: FakeGitHub, user: GitHubUser) -> httpx.Response:
    r = await c.post("/api/auth/github/start", json={"intent": "link"},
                     headers={"X-CSRF-Token": c.cookies.get("qp_csrf") or ""})
    assert r.status_code == 200, r.text
    return await c.get(github.approve(r.json()["authorize_url"], user))


@asynccontextmanager
async def _signed_in_browser(email: str):
    async with browser() as c:
        r = await c.post("/api/auth/login", json={"email": email, "password": PASSWORD})
        assert r.status_code == 200
        yield c


async def test_connect_github_in_settings_then_sign_in_with_it(instance, github) -> None:
    alice = await sign_in_new_user("alice@example.com", db.DEFAULT_ORG_ID)
    async with _signed_in_browser("alice@example.com") as c:
        no_csrf = await c.post("/api/auth/github/start", json={"intent": "link"})
        assert no_csrf.status_code == 403
        assert landed(await _link(c, github, octocat(email="alice@work.example"))) == "/settings/account?linked=github"
        assert [i["provider"] for i in (await c.get("/api/account/identities")).json()] == ["github"]

    async with browser() as fresh:
        assert landed(await github_round_trip(fresh, github, octocat(email="alice@work.example"))) == "/"
        assert (await fresh.get("/api/auth/me")).json()["user"]["id"] == alice.user.id


async def test_a_github_account_links_to_one_account_only(instance, github) -> None:
    await sign_in_new_user("alice@example.com", db.DEFAULT_ORG_ID)
    await sign_in_new_user("bob@example.com", db.DEFAULT_ORG_ID)
    async with _signed_in_browser("alice@example.com") as alice:
        await _link(alice, github, octocat())
    async with _signed_in_browser("bob@example.com") as bob:
        r = await _link(bob, github, octocat())
        assert landed(r) == "/settings/account?error=github_linked_elsewhere"
        assert (await bob.get("/api/account/identities")).json() == []


async def test_linking_needs_the_same_signed_in_user_at_the_end(instance, github) -> None:
    await sign_in_new_user("alice@example.com", db.DEFAULT_ORG_ID)
    async with _signed_in_browser("alice@example.com") as c:
        r = await c.post("/api/auth/github/start", json={"intent": "link"},
                         headers={"X-CSRF-Token": c.cookies["qp_csrf"]})
        await c.post("/api/auth/logout", headers={"X-CSRF-Token": c.cookies["qp_csrf"]})
        result = await c.get(github.approve(r.json()["authorize_url"], octocat()))
        assert landed(result) == "/settings/account?error=github_link_signed_out"
    assert await db.get_identity_owner("github", "1") is None


async def test_github_only_accounts_cannot_unlink_their_only_sign_in(instance, github, monkeypatch) -> None:
    monkeypatch.setenv("QP_SIGNUP_MODE", "open")
    async with browser() as c:
        await github_round_trip(c, github, octocat())
        csrf = {"X-CSRF-Token": c.cookies["qp_csrf"]}
        r = await c.delete("/api/account/identities/github", headers=csrf)
        assert r.status_code == 409 and r.json()["code"] == "LAST_SIGN_IN_METHOD"

        await c.post("/api/auth/password/change", json={"new_password": PASSWORD}, headers=csrf)
        assert (await c.delete("/api/account/identities/github", headers=csrf)).status_code == 200
        assert (await c.get("/api/auth/me")).json()["user"]["github_login"] is None


# --------------------------------------------------------------------------- invitations


async def test_accept_an_invite_by_signing_up_with_github(instance, github) -> None:
    token, _ = await db.create_invite(db.DEFAULT_ORG_ID, "work@example.com", "developer", None)
    octo = GitHubUser(id=5, login="octo5", emails=[{"email": "home@example.com", "primary": True, "verified": True},
                                                  {"email": "work@example.com", "primary": False, "verified": True}])
    async with browser() as c:
        r = await c.post("/api/auth/github/start", json={"intent": "invite", "invite_token": token})
        assert landed(await c.get(github.approve(r.json()["authorize_url"], octo))) == "/"
        me = (await c.get("/api/auth/me")).json()
    assert me["user"]["email"] == "work@example.com"  # the invited address, which GitHub verified
    assert me["active_org"]["id"] == db.DEFAULT_ORG_ID and me["active_org"]["role"] == "developer"


async def test_invite_via_github_needs_the_invited_email_verified_there(instance, github) -> None:
    token, _ = await db.create_invite(db.DEFAULT_ORG_ID, "work@example.com", "developer", None)
    unverified = GitHubUser(id=6, login="octo6", emails=[
        {"email": "home@example.com", "primary": True, "verified": True},
        {"email": "work@example.com", "primary": False, "verified": False}])
    async with browser() as c:
        r = await c.post("/api/auth/github/start", json={"intent": "invite", "invite_token": token})
        result = await c.get(github.approve(r.json()["authorize_url"], unverified))
        assert landed(result) == "/login?error=invite_email_mismatch"
    assert await db.get_user_by_email("work@example.com") is None
    assert await db.get_pending_invite(token) is not None  # still usable


@pytest.mark.parametrize("case", ["join", "mismatch", "claimed"])
async def test_github_invite_for_linked_account(instance, monkeypatch, case) -> None:
    """A linked user must join the invited org, even when another org sorts first."""
    user = await sign_in_new_user("alice@example.com", db.DEFAULT_ORG_ID)
    await db.link_identity(user.user.id, db.NewIdentity("github", "42", login="alice"))
    org = await db.create_org("Zebra", "zebra")
    email = "bob@example.com" if case == "mismatch" else user.user.email
    token, _ = await db.create_invite(org["id"], email, "developer", None)

    if case == "claimed":
        # Another tab accepts after the callback has checked the invitation.
        original = db.sign_in_with_identity

        async def race(identity):
            invite = await db.get_pending_invite(token)
            assert await db.accept_invite(invite, user.user.id)
            return await original(identity)

        monkeypatch.setattr(db, "sign_in_with_identity", race)

    async def profile(code, verifier):
        return github_oauth.GitHubProfile("42", "alice", "Alice", user.user.email, None, (user.user.email,))

    monkeypatch.setattr(github_oauth, "authorization_url", lambda state, verifier: f"https://example.com/?state={state}")
    monkeypatch.setattr(github_oauth, "fetch_profile", profile)
    async with browser() as c:
        r = await c.post("/api/auth/github/start", json={"intent": "invite", "invite_token": token, "next": "/app"})
        state = parse_qs(urlparse(r.json()["authorize_url"]).query)["state"][0]
        result = await c.get("/api/auth/github/callback", params={"code": "test", "state": state})
        if case == "join":
            assert landed(result) == "/app"
            assert (await c.get("/api/auth/me")).json()["active_org"]["id"] == org["id"]
            assert await db.get_pending_invite(token) is None
        else:
            error = "invite_email_mismatch" if case == "mismatch" else "invite_invalid"
            assert landed(result) == f"/login?error={error}"
            assert "qp_session" not in c.cookies
            if case == "mismatch":
                assert await db.get_pending_invite(token) is not None


async def test_a_preferred_org_is_only_used_if_the_user_is_a_member(instance) -> None:
    """start_session's preferred org (used after accepting an invite) can't pick an org you're not in."""
    from starlette.requests import Request
    from starlette.responses import Response

    from app.api.auth_common import start_session

    member = await sign_in_new_user("member@example.com", db.DEFAULT_ORG_ID)
    elsewhere = await db.create_org(name="Elsewhere", slug="elsewhere")
    request = Request({"type": "http", "method": "GET", "path": "/", "headers": [], "client": ("127.0.0.1", 1)})
    body = await start_session(request, Response(), member.user, preferred_org_id=elsewhere["id"])
    assert body["active_org_id"] == db.DEFAULT_ORG_ID
