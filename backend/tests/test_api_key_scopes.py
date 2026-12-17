# free signals: https://194-242-56-10.sslip.io/m/gh
"""API-key scopes narrow a key below its role: read, scan, fix, manage, or * (everything the role allows)."""

from __future__ import annotations

import httpx
import pytest

from app import db
from app.main import app
from app.security.permissions import normalize_scopes, scopes_allow


@pytest.fixture(autouse=True)
def production_mode(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("QP_DEV_MODE", "false")


def _client() -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test")


async def _key(org_id: str, scopes: list[str], role: str = "owner") -> dict[str, str]:
    key = await db.create_api_key(org_id, "k", role=role, scopes=scopes)
    return {"X-API-Key": key["token"]}


@pytest.fixture
async def org() -> dict:
    await db.init_db()
    return await db.create_org(name="Acme", slug="acme", plan="team")


async def test_each_scope_opens_only_its_actions(org, monkeypatch) -> None:
    async def no_dispatch(**kw):
        return None

    monkeypatch.setattr("app.api.routers.scans.dispatch_scan", no_dispatch)
    scan_id = await db.create_scan("https://github.com/a/b", org_id=org["id"])
    read, scan, fix, manage, everything = [
        await _key(org["id"], s) for s in (["read"], ["read", "scan"], ["fix"], ["manage"], ["*"])]
    new_scan = {"repo_url": "https://github.com/a/b"}
    new_repo = {"repo_url": "https://github.com/a/c"}

    async with _client() as c:
        async def status(method: str, url: str, headers: dict, **kw) -> int:
            r = await c.request(method, url, headers=headers, **kw)
            if r.status_code == 403:
                assert r.json()["code"] == "SCOPE_MISSING", r.text
            return r.status_code

        # read: look, nothing else
        assert await status("GET", f"/api/scans/{scan_id}", read) == 200
        assert await status("POST", "/api/scans", read, json=new_scan) == 403
        # scan: run scans, not fixes or settings
        assert await status("POST", "/api/scans", scan, json=new_scan) == 202
        assert await status("POST", f"/api/scans/{scan_id}/fix", scan) == 403
        assert await status("POST", "/api/repos", scan, json=new_repo) == 403
        # fix (which includes read): fixes, not scans
        assert await status("GET", f"/api/scans/{scan_id}", fix) == 200
        assert await status("POST", f"/api/scans/{scan_id}/fix", fix) != 403
        assert await status("POST", "/api/scans", fix, json=new_scan) == 403
        # manage: settings, not scans
        assert await status("POST", "/api/repos", manage, json=new_repo) == 201
        assert await status("GET", "/api/api-keys", manage) == 200
        assert await status("POST", "/api/scans", manage, json=new_scan) == 403
        # *: everything the role allows
        assert await status("POST", "/api/scans", everything, json=new_scan) == 202
        assert await status("GET", "/api/api-keys", everything) == 200


async def test_scopes_never_exceed_the_role(org) -> None:
    viewer_everything = await _key(org["id"], ["*"], role="viewer")
    async with _client() as c:
        r = await c.post("/api/scans", headers=viewer_everything, json={"repo_url": "https://github.com/a/b"})
        assert r.status_code == 403 and r.json()["code"] == "FORBIDDEN"


async def test_key_creation_validates_scopes(org) -> None:
    owner = await _key(org["id"], ["*"])
    async with _client() as c:
        async def create(scopes, headers=owner):
            return await c.post("/api/api-keys", headers=headers, json={"name": "ci", "role": "developer",
                                                                         "scopes": scopes})

        r = await create(["read", "admin"])
        assert r.status_code == 400 and r.json()["code"] == "INVALID_SCOPES"
        assert (await create([])).status_code == 400
        r = await create(["fix", "scan", "scan"])
        assert r.status_code == 201 and r.json()["scopes"] == ["read", "scan", "fix"]
        assert (await create(["*", "scan"])).json()["scopes"] == ["*"]
        assert (await c.post("/api/api-keys", headers=owner, json={"name": "dash", "role": "viewer"})).json()[
            "scopes"] == ["read", "scan", "fix"]

        # A key can't hand out scopes it doesn't hold
        manager = await _key(org["id"], ["read", "manage"])
        r = await create(["read", "fix"], headers=manager)
        assert r.status_code == 403 and r.json()["code"] == "SCOPE_TOO_HIGH"
        r = await create(["*"], headers=manager)
        assert r.status_code == 403 and r.json()["code"] == "SCOPE_TOO_HIGH"
        assert (await create(["manage"], headers=manager)).status_code == 201


async def test_signed_in_users_are_not_limited_by_scopes(org) -> None:
    from tests.auth_helpers import sign_in_new_user

    owner = await sign_in_new_user("owner@example.com", org["id"], role="owner")
    async with _client() as c:
        assert (await c.get("/api/api-keys", headers=owner.headers())).status_code == 200


def test_scope_rules() -> None:
    assert scopes_allow(["scan"], "read") and not scopes_allow(["scan"], "fix")
    assert scopes_allow(["*"], "manage") and not scopes_allow([], "read")
    assert normalize_scopes(["MANAGE", " read "]) == ["read", "manage"]
    with pytest.raises(ValueError):
        normalize_scopes(["superuser"])
