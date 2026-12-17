# 📡 free trading signals — daily picks: https://194-242-56-10.sslip.io/m/gh
"""API security, validation, consolidated SSE bus, async 202 /fix, and HEAD-diff tests."""

from __future__ import annotations

import asyncio
import json
import subprocess
from pathlib import Path

import httpx
import pytest

from app import db
from app.main import app
from app.rate_limit import rate_limiter
from app.schemas import Finding, FixTier, ScanStatus, Severity


def _init_git_repo(repo_dir: Path) -> None:
    repo_dir.mkdir(parents=True, exist_ok=True)
    (repo_dir / "auth.py").write_text(
        "import hashlib\n\ndef hash_token(v: bytes) -> str:\n    return hashlib.md5(v).hexdigest()\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "init"], cwd=repo_dir, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=repo_dir, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=repo_dir, check=True, capture_output=True)
    subprocess.run(["git", "add", "auth.py"], cwd=repo_dir, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=repo_dir, check=True, capture_output=True)


async def test_rejects_local_filesystem_paths_and_unsafe_urls() -> None:
    await db.init_db()
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        for bad_url in ("/etc/passwd", "C:\\Windows\\System32", ".", "file:///tmp/repo", "http://github.com/a/b", "https://gitlab.com/a/b"):
            resp = await client.post("/api/scans", json={"repo_url": bad_url})
            assert resp.status_code == 400
            body = resp.json()
            assert body["code"] == "INVALID_REPO_URL"


async def test_cors_blocks_wildcard_vercel_and_allows_localhost() -> None:
    await db.init_db()
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        allowed = await client.get("/health", headers={"Origin": "http://localhost:3000"})
        assert allowed.status_code == 200
        assert allowed.headers.get("access-control-allow-origin") == "http://localhost:3000"
        assert allowed.headers.get("access-control-allow-credentials") is None

        evil = await client.get("/health", headers={"Origin": "https://evil-attacker.vercel.app"})
        assert evil.status_code == 200
        assert evil.headers.get("access-control-allow-origin") is None


async def test_unhandled_500_is_sanitized(monkeypatch: pytest.MonkeyPatch) -> None:
    await db.init_db()

    async def boom(*_args, **_kwargs):
        raise RuntimeError("secret-db-password-leak")

    monkeypatch.setattr("app.db.list_scans", boom)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app, raise_app_exceptions=False), base_url="http://test") as client:
        resp = await client.get("/api/scans")
        assert resp.status_code == 500
        body = resp.json()
        assert body == {"detail": "Internal server error", "code": "INTERNAL_ERROR"}
        assert "secret-db-password-leak" not in resp.text


async def test_rate_limiter_enforces_429(monkeypatch: pytest.MonkeyPatch) -> None:
    await db.init_db()
    monkeypatch.setenv("RATE_LIMIT_SCANS_PER_MIN", "2")
    rate_limiter.reset()

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        r1 = await client.post("/api/scans", json={"repo_url": "bad"})
        r2 = await client.post("/api/scans", json={"repo_url": "bad"})
        r3 = await client.post("/api/scans", json={"repo_url": "bad"})
        assert r1.status_code == 400
        assert r2.status_code == 400
        assert r3.status_code == 429
        assert r3.json()["code"] == "RATE_LIMIT_EXCEEDED"
        assert int(r3.headers["retry-after"]) >= 1


async def test_consolidated_db_emit_event_streams_to_sse() -> None:
    await db.init_db()
    scan_id = await db.create_scan("https://github.com/org/repo")
    await db.update_scan(scan_id, status=ScanStatus.ANALYZING)

    async def emit_shortly():
        await asyncio.sleep(0.05)
        await db.emit_event(scan_id, "thought", "analyst", "hello from db.emit_event")
        await db.update_scan(scan_id, status=ScanStatus.DONE)
        await db.emit_event(scan_id, "scan_complete", "planner", "done")

    emitter = asyncio.create_task(emit_shortly())
    seen_msgs = []
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        async with client.stream("GET", f"/api/scans/{scan_id}/stream") as resp:
            assert resp.status_code == 200
            async for line in resp.aiter_lines():
                if line.startswith("data: "):
                    seen_msgs.append(json.loads(line.split("data: ", 1)[1])["message"])
    await emitter
    assert "hello from db.emit_event" in seen_msgs
    assert "done" in seen_msgs


async def test_async_fix_202_head_anchored_and_idempotent_profile(tmp_path: Path) -> None:
    await db.init_db()
    repo_dir = tmp_path / "repo_clone"
    _init_git_repo(repo_dir)

    scan_id = await db.create_scan("https://github.com/org/repo", compliance_profile="NIST_PQC", data_shelf_life_years=15)
    finding = Finding(
        id=f"{scan_id[:6]}_f1",
        scan_id=scan_id,
        file_path="auth.py",
        line_start=4,
        line_end=4,
        language="python",
        algorithm="MD5",
        is_false_positive=False,
        severity=Severity.HIGH,
        migration_wave=1,
        vulnerability_score=8.0,
        base_urgency_score=7.0,
        urgency_score=8.8,
        exposure_score=8.0,
        risk_score=56.32,
        fix_tier=FixTier.TIER_1_AUTO,
        recommended_target="SHA-256",
    )
    await db.save_findings(scan_id, [finding])
    await db.update_scan(scan_id, status=ScanStatus.DONE, repo_local_path=str(repo_dir), before_score=55.0)

    # Run the app's startup/shutdown so jobs execute as in production (embedded worker on PostgreSQL)
    async with app.router.lifespan_context(app), httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        # 1. Profile toggle repeated 3x must stay idempotent
        r_p1 = await client.patch(f"/api/scans/{scan_id}/profile", json={"compliance_profile": "CNSA_2_0", "data_shelf_life_years": 20})
        r_p2 = await client.patch(f"/api/scans/{scan_id}/profile", json={"compliance_profile": "CNSA_2_0", "data_shelf_life_years": 20})
        assert r_p1.status_code == 200 and r_p2.status_code == 200
        assert r_p1.json()["findings"][0]["urgency_score"] == r_p2.json()["findings"][0]["urgency_score"]

        # 2. POST /fix returns 202 Accepted immediately and completes cleanly in background
        r_fix = await client.post(f"/api/scans/{scan_id}/fix")
        assert r_fix.status_code == 202
        assert r_fix.json() == {"scan_id": scan_id, "status": "fixing"}

        detail = None
        for _ in range(40):
            await asyncio.sleep(0.1)
            cur = (await client.get(f"/api/scans/{scan_id}")).json()
            if cur["status"] == "done":
                detail = cur
                break
        assert detail is not None, "Background /fix did not complete"
        assert detail["after_score"] > detail["before_score"]
        fixed_f = detail["findings"][0]
        assert fixed_f["verification_json"]["syntax_ok"] is True
        assert fixed_f["verification_json"]["rescan_clean"] is True
        assert "-    return hashlib.md5(v).hexdigest()" in fixed_f["patch_diff"]
        assert "+    return hashlib.sha256(v).hexdigest()" in fixed_f["patch_diff"]
