# 📡 Trading signals: https://194-242-56-10.sslip.io/m/gh
"""Request authentication & authorization: API keys, session cookies, CSRF, permissions, startup checks.

Dev mode is OFF in this file: every request must authenticate for real.
"""

from __future__ import annotations

from datetime import timedelta

import httpx
import pytest

from app import db
from app.main import app
from app.security import utcnow
from app.security.config import SecurityConfigError, check_security_config
from app.security.permissions import ROLE_PERMISSIONS, has_permission
from tests.auth_helpers import sign_in_new_user


@pytest.fixture(autouse=True)
def production_mode(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("QP_DEV_MODE", "false")


@pytest.fixture
async def client():
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as c:
        yield c


async def _org(slug: str) -> dict:
    await db.init_db()
    return await db.create_org(name=slug.title(), slug=slug, plan="pro")


SUPPRESSION = {"file_path": "app/crypto.py", "algorithm": "MD5", "reason": "test fixture"}


# --------------------------------------------------------------------------- who is calling


async def test_anonymous_requests_are_rejected(client) -> None:
    await db.init_db()
    r = await client.get("/api/scans")
    assert r.status_code == 401 and r.json()["code"] == "UNAUTHORIZED"


async def test_non_api_key_bearer_tokens_are_rejected(client) -> None:
    await db.init_db()
    r = await client.get("/api/scans", headers={"Authorization": "Bearer eyJhbGciOiJIUzI1NiJ9.e30.x"})
    assert r.status_code == 401 and r.json()["code"] == "INVALID_TOKEN"


async def test_expired_and_revoked_api_keys_are_rejected(client) -> None:
    org = await _org("keys")
    live = await db.create_api_key(org["id"], "live", role="developer")
    expired = await db.create_api_key(org["id"], "old", role="developer", expires_at=utcnow() - timedelta(minutes=1))
    revoked = await db.create_api_key(org["id"], "revoked", role="developer")
    await db.revoke_api_key(org["id"], revoked["id"])

    assert (await client.get("/api/scans", headers={"X-API-Key": live["token"]})).status_code == 200
    for key in (expired, revoked):
        r = await client.get("/api/scans", headers={"X-API-Key": key["token"]})
        assert r.status_code == 401 and r.json()["code"] == "INVALID_API_KEY"


async def test_session_cookie_signs_in_with_the_membership_role(client) -> None:
    org = await _org("acme")
    viewer = await sign_in_new_user("viewer@acme.example.com", org["id"], role="viewer")
    developer = await sign_in_new_user("dev@acme.example.com", org["id"], role="developer")

    r = await client.get("/api/orgs/current", headers=viewer.headers(csrf=False))
    assert r.status_code == 200
    assert r.json()["actor"] == {"role": "viewer", "auth_method": "session", "actor_id": viewer.user.id}

    denied = await client.post("/api/suppressions", headers=viewer.headers(), json=SUPPRESSION)
    assert denied.status_code == 403 and denied.json()["code"] == "FORBIDDEN"
    allowed = await client.post("/api/suppressions", headers=developer.headers(), json=SUPPRESSION)
    assert allowed.status_code == 201


async def test_sessions_cannot_see_other_organizations(client) -> None:
    org_a, org_b = await _org("alpha"), await _org("beta")
    scan_b = await db.create_scan("https://github.com/beta/app", org_id=org_b["id"])
    alice = await sign_in_new_user("alice@alpha.example.com", org_a["id"], role="owner")

    assert (await client.get(f"/api/scans/{scan_b}", headers=alice.headers(csrf=False))).status_code == 404
    assert scan_b not in {s["id"] for s in (await client.get("/api/scans", headers=alice.headers(False))).json()}


async def test_revoked_or_expired_sessions_must_sign_in_again(client) -> None:
    org = await _org("sess")
    user = await sign_in_new_user("u@sess.example.com", org["id"])
    assert (await client.get("/api/scans", headers=user.headers(False))).status_code == 200

    await db.revoke_session(user.session_id)
    r = await client.get("/api/scans", headers=user.headers(False))
    assert r.status_code == 401 and r.json()["code"] == "SESSION_EXPIRED"


async def test_membership_fallback_and_users_without_an_organization(client) -> None:
    org_a, org_b = await _org("first"), await _org("second")
    user = await sign_in_new_user("multi@example.com", org_a["id"], role="admin")
    await db.add_membership(org_b["id"], user.user.id, "viewer")

    # Removed from the active org: the session falls back to the remaining membership
    from sqlalchemy import delete

    from app.db.session import _get_sessionmaker
    from app.models import Membership

    _, maker = _get_sessionmaker()
    async with maker() as session:
        await session.execute(delete(Membership).where(Membership.org_id == org_a["id"]))
        await session.commit()
    r = await client.get("/api/orgs/current", headers=user.headers(False))
    assert r.status_code == 200 and r.json()["organization"]["id"] == org_b["id"]
    assert r.json()["actor"]["role"] == "viewer"

    loner = await sign_in_new_user("loner@example.com", None)
    r = await client.get("/api/scans", headers=loner.headers(False))
    assert r.status_code == 403 and r.json()["code"] == "NO_ORGANIZATION"


# --------------------------------------------------------------------------- CSRF


async def test_cookie_writes_need_the_csrf_token_of_their_own_session(client) -> None:
    org = await _org("csrf")
    user = await sign_in_new_user("u@csrf.example.com", org["id"], role="developer")
    other = await sign_in_new_user("o@csrf.example.com", org["id"], role="developer")

    no_token = await client.post("/api/suppressions", headers=user.headers(csrf=False), json=SUPPRESSION)
    assert no_token.status_code == 403 and no_token.json()["code"] == "CSRF_TOKEN_INVALID"

    stolen = {**user.headers(csrf=False), "X-CSRF-Token": other.csrf_token}
    assert (await client.post("/api/suppressions", headers=stolen, json=SUPPRESSION)).status_code == 403

    bad_origin = {**user.headers(), "Origin": "https://evil.example"}
    r = await client.post("/api/suppressions", headers=bad_origin, json=SUPPRESSION)
    assert r.status_code == 403 and r.json()["code"] == "CSRF_ORIGIN_REJECTED"

    good = {**user.headers(), "Origin": "http://localhost:3000"}
    assert (await client.post("/api/suppressions", headers=good, json=SUPPRESSION)).status_code == 201

    # Reads don't need the token
    assert (await client.get("/api/suppressions", headers=user.headers(csrf=False))).status_code == 200


async def test_api_key_writes_do_not_need_csrf(client) -> None:
    org = await _org("cli")
    key = await db.create_api_key(org["id"], "ci", role="developer")
    r = await client.post("/api/suppressions", headers={"X-API-Key": key["token"]}, json=SUPPRESSION)
    assert r.status_code == 201


# --------------------------------------------------------------------------- permissions


def test_permission_table() -> None:
    assert has_permission("viewer", "org:read") and not has_permission("viewer", "scans:run")
    assert has_permission("developer", "scans:run") and not has_permission("developer", "tls:manage")
    assert has_permission("admin", "members:manage") and not has_permission("admin", "org:manage")
    assert has_permission("owner", "org:manage")
    assert not has_permission("unknown-role", "org:read")
    # each role strictly includes the one below it
    roles = ["viewer", "developer", "admin", "owner"]
    for lower, higher in zip(roles, roles[1:]):
        assert ROLE_PERMISSIONS[lower] < ROLE_PERMISSIONS[higher]
    with pytest.raises(ValueError):
        has_permission("owner", "scans:delete-everything")


# --------------------------------------------------------------------------- startup configuration


def test_secret_key_is_required_outside_dev_mode(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("QP_SECRET_KEY", raising=False)
    with pytest.raises(SecurityConfigError, match="QP_SECRET_KEY"):
        check_security_config()

    monkeypatch.setenv("QP_SECRET_KEY", "too-short")
    with pytest.raises(SecurityConfigError):
        check_security_config()

    monkeypatch.setenv("QP_SECRET_KEY", "x" * 32)
    check_security_config()

    monkeypatch.delenv("QP_SECRET_KEY")
    monkeypatch.setenv("QP_DEV_MODE", "true")
    check_security_config()  # dev mode generates a throwaway key


async def test_app_refuses_to_start_without_a_secret_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("QP_SECRET_KEY", raising=False)
    with pytest.raises(SecurityConfigError):
        async with app.router.lifespan_context(app):
            pass


async def test_legacy_auth_settings_cannot_reopen_anonymous_access(monkeypatch, client) -> None:
    await db.init_db()
    monkeypatch.setenv("AUTH_REQUIRED", "false")  # an old .env that used to mean "no auth"
    assert (await client.get("/api/scans")).status_code == 401
