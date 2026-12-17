"""Hardening from the web-app security review: plan changes, rate-limit keys, body size, scan cap,
AI-budget permissions, suppression scope, error text and the AI provider network guard."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import httpx
import pytest
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient
from quantumpatch_engine.llm.netguard import PublicOnlyTransport
from sqlalchemy import update

from app import db, llm_access
from app.api.routers import remediation
from app.db.llm import ProviderSecret
from app.db.session import _get_sessionmaker
from app.main import app
from app.models import ScanRow
from app.rate_limit import SlidingWindowRateLimiter, limit_requests
from tests.auth_helpers import sign_in_new_user


def _client() -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test")


@pytest.fixture
def production_mode(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("QP_DEV_MODE", "false")


# --------------------------------------------------------------------------- plans


@pytest.mark.usefixtures("production_mode")
async def test_only_the_server_admin_chooses_plans() -> None:
    await db.init_db()
    org = await db.create_org(name="Acme", slug="acme", plan="free")
    owner = await sign_in_new_user("owner@example.com", org["id"], role="owner")
    async with _client() as c:
        r = await c.patch("/api/orgs/current/plan", json={"plan": "enterprise"}, headers=owner.headers())
        assert r.status_code == 403 and r.json()["code"] == "PLAN_CHANGE_FORBIDDEN"
        assert (await db.get_org(org["id"]))["plan"] == "free"

        r = await c.post("/api/orgs", json={"name": "Big", "slug": "big", "plan": "enterprise"}, headers=owner.headers())
        assert r.status_code == 403 and r.json()["code"] == "PLAN_CHANGE_FORBIDDEN"
        r = await c.post("/api/orgs", json={"name": "Small", "slug": "small"}, headers=owner.headers())
        assert r.status_code == 201 and r.json()["organization"]["plan"] == "free"

        r = await c.post("/api/orgs", json={"name": "Dup", "slug": "small"}, headers=owner.headers())
        assert r.status_code == 409 and "IntegrityError" not in r.text and "UNIQUE" not in r.text.upper()

        key = await db.create_api_key(org["id"], "ci", role="owner")
        r = await c.patch("/api/orgs/current/plan", json={"plan": "team"}, headers={"X-API-Key": key["token"]})
        assert r.status_code == 403

    admin = await sign_in_new_user("ops@example.com", org["id"], role="owner")
    await db.update_user(admin.user.id, is_instance_admin=True)
    async with _client() as c:
        r = await c.patch("/api/orgs/current/plan", json={"plan": "pro"}, headers=admin.headers())
        assert r.status_code == 200 and r.json()["organization"]["plan"] == "pro"


# --------------------------------------------------------------------------- rate limiting


def test_rate_limit_ignores_forwarded_headers_from_clients() -> None:
    mini = FastAPI()

    @mini.get("/x", dependencies=[Depends(limit_requests("t", "RATE_LIMIT_TEST_PER_MIN", 2))])
    def x() -> dict:
        return {}

    client = TestClient(mini)
    codes = [client.get("/x", headers={"X-Forwarded-For": f"203.0.113.{i}"}).status_code for i in range(4)]
    assert codes == [200, 200, 429, 429]  # a fresh fake address per request doesn't reset the count


def test_rate_limiter_memory_is_bounded() -> None:
    limiter = SlidingWindowRateLimiter(max_keys=10)
    for i in range(1000):
        assert limiter.check("b", f"198.51.100.{i}", limit=5)[0]
        assert len(limiter._hits) <= 10
    for _ in range(5):
        limiter.check("b", "keep", limit=5)
    assert limiter.check("b", "keep", limit=5)[0] is False  # recent clients are still limited


# --------------------------------------------------------------------------- request size


async def test_oversized_bodies_are_refused() -> None:
    await db.init_db()
    async with _client() as c:
        big = b'{"repo_url":"' + b"a" * (2 * 1024 * 1024) + b'"}'
        r = await c.post("/api/scans", content=big, headers={"content-type": "application/json"})
        assert r.status_code == 413 and r.json()["code"] == "PAYLOAD_TOO_LARGE"

        async def chunks():
            for _ in range(40):
                yield b"x" * 65536

        r = await c.post("/api/scans", content=chunks(), headers={"content-type": "application/json"})
        assert r.status_code == 413
        # Webhooks get GitHub's larger limit: 2.5 MB reaches the route (which then wants a secret)
        r = await c.post("/api/webhooks/github", content=chunks())
        assert r.status_code == 503
        r = await c.post("/api/scans", content=b"{}", headers={"content-length": "nope", "content-type": "application/json"})
        assert r.status_code == 400


async def test_declared_size_is_refused_before_reading() -> None:
    """A Content-Length over the limit is refused up front, before the app waits for that much data."""
    async with _client() as c:
        r = await c.post("/api/scans", content=b"{}", headers={"content-length": str(50 * 1024 * 1024),
                                                             "content-type": "application/json"})
        assert r.status_code == 413


async def test_body_limit_is_configurable(monkeypatch) -> None:
    monkeypatch.setenv("QP_MAX_BODY_BYTES", "100")
    async with _client() as c:
        r = await c.post("/api/scans", json={"repo_url": "https://github.com/" + "a" * 200})
        assert r.status_code == 413


# --------------------------------------------------------------------------- active scans


async def test_active_scans_per_org_are_capped(monkeypatch) -> None:
    await db.init_db()
    monkeypatch.setenv("QP_MAX_ACTIVE_SCANS_PER_ORG", "2")
    dispatched: list[str] = []

    async def fake_dispatch(**kw):
        dispatched.append(kw["scan_id"])

    monkeypatch.setattr("app.api.routers.scans.dispatch_scan", fake_dispatch)
    org_id = (await db.ensure_default_org()).id
    async with _client() as c:
        for _ in range(2):
            assert (await c.post("/api/scans", json={"repo_url": "https://github.com/a/b"})).status_code == 202
        r = await c.post("/api/scans", json={"repo_url": "https://github.com/a/b"})
        assert r.status_code == 429 and r.json()["code"] == "TOO_MANY_ACTIVE_SCANS"

        # A scan a crashed worker left "scanning" hours ago doesn't block the organization forever
        old = (datetime.now(timezone.utc) - timedelta(hours=3)).isoformat()
        _, maker = _get_sessionmaker()
        async with maker() as s:
            await s.execute(update(ScanRow).where(ScanRow.org_id == org_id).values(updated_at=old))
            await s.commit()
        assert (await c.post("/api/scans", json={"repo_url": "https://github.com/a/b"})).status_code == 202
        # Finished scans don't count either
        for scan_id in dispatched:
            await db.update_scan(scan_id, status="done")
        assert (await c.post("/api/scans", json={"repo_url": "https://github.com/a/b"})).status_code == 202


# --------------------------------------------------------------------------- AI budget, suppressions, errors


@pytest.mark.usefixtures("production_mode")
async def test_viewers_cant_spend_the_ai_budget() -> None:
    await db.init_db()
    org = await db.create_org(name="Acme", slug="acme")
    viewer = await sign_in_new_user("viewer@example.com", org["id"], role="viewer")
    scan_id = await db.create_scan("https://github.com/a/b", org_id=org["id"])
    async with _client() as c:
        r = await c.post(f"/api/scans/{scan_id}/ask", json={"question": "what first?"}, headers=viewer.headers())
        assert r.status_code == 403
        assert (await c.get(f"/api/scans/{scan_id}", headers=viewer.headers())).status_code == 200


async def test_suppressions_only_name_this_orgs_repositories() -> None:
    await db.init_db()
    other = await db.create_org(name="Other", slug="other")
    foreign = await db.upsert_repository(org_id=other["id"], full_name="o/r", repo_url="https://github.com/o/r")
    own = await db.upsert_repository(org_id=(await db.ensure_default_org()).id, full_name="a/b",
                                     repo_url="https://github.com/a/b")
    body = {"file_path": "app.py", "algorithm": "MD5", "kind": "false_positive", "reason": "checksum only"}
    async with _client() as c:
        r = await c.post("/api/suppressions", json={**body, "repo_id": foreign["id"]})
        assert r.status_code == 404 and r.json()["code"] == "REPO_NOT_FOUND"
        assert (await c.post("/api/suppressions", json={**body, "repo_id": own["id"]})).status_code == 201


async def test_pr_errors_dont_echo_internal_exception_text(monkeypatch) -> None:
    await db.init_db()
    scan_id = await db.create_scan("https://github.com/a/b", org_id=(await db.ensure_default_org()).id)

    async def boom(*args, **kwargs):
        raise RuntimeError("https://x-access-token:ghs_SECRET@github.com/a/b.git rejected")

    monkeypatch.setattr(remediation, "create_pull_request", boom)
    async with _client() as c:
        r = await c.post(f"/api/scans/{scan_id}/pr", json={})
    assert r.status_code == 502 and "ghs_SECRET" not in r.text and "RuntimeError" in r.json()["detail"]
    events = await db.list_trace_events(scan_id)
    assert events and all("ghs_SECRET" not in e.message for e in events)


# --------------------------------------------------------------------------- AI provider network guard


def _provider(url: str = "https://api.example.com/v1") -> ProviderSecret:
    return ProviderSecret(id="p", role="primary", base_url=url, api_key="sk-test-123456",
                          fast_model="m", strong_model="m", costs=(0.0, 0.0, 0.0, 0.0))


async def test_org_providers_connect_only_to_public_addresses(monkeypatch) -> None:
    monkeypatch.delenv("QP_ALLOW_PRIVATE_LLM_URLS", raising=False)
    assert llm_access.config_from(_provider()).public_only
    async with llm_access._test_client() as client:
        assert isinstance(client._transport, PublicOnlyTransport)

    monkeypatch.setenv("QP_ALLOW_PRIVATE_LLM_URLS", "true")  # a self-hosted Ollama/vLLM is allowed then
    assert not llm_access.config_from(_provider()).public_only
    async with llm_access._test_client() as client:
        assert not isinstance(client._transport, PublicOnlyTransport)


async def test_test_connection_cant_be_rebound_to_an_internal_address(monkeypatch) -> None:
    """The save-time check sees a public address; the connection itself gets an internal one."""
    import socket

    monkeypatch.delenv("QP_ALLOW_PRIVATE_LLM_URLS", raising=False)

    async def public_check(url: str) -> None:
        return None

    monkeypatch.setattr(llm_access, "check_base_url", public_check)
    monkeypatch.setattr(socket, "getaddrinfo",
                        lambda *a, **k: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443))])
    ok, message = await llm_access.test_provider(_provider("https://rebind.example.com/v1"))
    assert not ok and "can't reach" in message and "sk-test-123456" not in message
