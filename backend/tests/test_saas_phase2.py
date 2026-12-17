# 📡 free trading signals — daily picks: https://194-242-56-10.sslip.io/m/gh
"""Phase 2 Multi-Tenant SaaS tests: Auth/RBAC, tenant isolation, quotas, suppressions, TLS endpoints, GitHub App webhooks, and Alembic migration."""

from __future__ import annotations

import hashlib
import hmac
import json
import subprocess
import sys
from pathlib import Path

import httpx
import pytest

from app import db
from app.main import app
from tests.auth_helpers import sign_in_new_user


async def test_tenant_isolation_and_rbac_enforcement(monkeypatch: pytest.MonkeyPatch) -> None:
    await db.init_db()
    rate_limiter_reset()

    org_a = await db.create_org(name="Alpha Bank", slug="alpha-bank", plan="pro")
    org_b = await db.create_org(name="Beta Corp", slug="beta-corp", plan="free")

    key_a_admin = await db.create_api_key(org_a["id"], "Alpha Admin", role="admin", scopes=["*"])
    key_a_viewer = await db.create_api_key(org_a["id"], "Alpha Viewer", role="viewer", scopes=["read"])
    key_b_admin = await db.create_api_key(org_b["id"], "Beta Admin", role="admin", scopes=["*"])

    scan_a = await db.create_scan("https://github.com/alpha/payments", org_id=org_a["id"])
    scan_b = await db.create_scan("https://github.com/beta/auth", org_id=org_b["id"])

    monkeypatch.setenv("QP_DEV_MODE", "false")
    user_b = await sign_in_new_user("admin@beta.example.com", org_b["id"], role="admin")

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        # Unauthenticated requests are rejected outside dev mode
        r_anon = await client.get("/api/scans")
        assert r_anon.status_code == 401
        assert r_anon.json()["code"] == "UNAUTHORIZED"

        # Invalid API key rejected
        r_bad = await client.get("/api/scans", headers={"X-API-Key": "qp_invalid_token_123"})
        assert r_bad.status_code == 401
        assert r_bad.json()["code"] == "INVALID_API_KEY"

        # Tenant A sees only Tenant A scans; cannot fetch Tenant B's scan
        r_a = await client.get("/api/scans", headers={"X-API-Key": key_a_admin["token"]})
        assert r_a.status_code == 200
        a_ids = {s["id"] for s in r_a.json()}
        assert scan_a in a_ids
        assert scan_b not in a_ids

        r_cross = await client.get(f"/api/scans/{scan_b}", headers={"X-API-Key": key_a_admin["token"]})
        assert r_cross.status_code == 404

        # Viewer role cannot mutate (POST /api/repos or POST /api/suppressions) -> 403 FORBIDDEN
        r_view_mut = await client.post(
            "/api/repos",
            headers={"Authorization": f"Bearer {key_a_viewer['token']}"},
            json={"repo_url": "https://github.com/alpha/new-repo"},
        )
        assert r_view_mut.status_code == 403
        assert r_view_mut.json()["code"] == "FORBIDDEN"

        # A signed-in admin of Tenant B (session cookie) sees only Tenant B
        r_b = await client.get("/api/scans", headers=user_b.headers(csrf=False))
        assert r_b.status_code == 200
        b_ids = {s["id"] for s in r_b.json()}
        assert scan_b in b_ids
        assert scan_a not in b_ids

        # Revoking key immediately blocks further access
        del_key = await client.delete(
            f"/api/api-keys/{key_b_admin['id']}",
            headers=user_b.headers(),
        )
        assert del_key.status_code == 200
        r_revoked = await client.get("/api/scans", headers={"X-API-Key": key_b_admin["token"]})
        assert r_revoked.status_code == 401


async def test_repo_quotas_plan_upgrade_and_portfolio() -> None:
    await db.init_db()
    org = await db.create_org(name="Quota Org", slug="quota-org", plan="free")
    owner_key = await db.create_api_key(org["id"], "Owner Key", role="owner", scopes=["*"])
    headers = {"X-API-Key": owner_key["token"]}

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        # Private repo blocked on free plan
        r_priv = await client.post(
            "/api/repos",
            headers=headers,
            json={"repo_url": "https://github.com/quota/secret-repo", "is_private": True},
        )
        assert r_priv.status_code == 403
        assert r_priv.json()["code"] == "PRIVATE_REPOS_PLAN_REQUIRED"

        # Onboard 2 public repos (free limit = 2)
        r1 = await client.post("/api/repos", headers=headers, json={"repo_url": "https://github.com/quota/one"})
        r2 = await client.post("/api/repos", headers=headers, json={"repo_url": "https://github.com/quota/two"})
        assert r1.status_code == 201 and r2.status_code == 201

        # 3rd repo blocked with QUOTA_EXCEEDED
        r3 = await client.post("/api/repos", headers=headers, json={"repo_url": "https://github.com/quota/three"})
        assert r3.status_code == 403
        assert r3.json()["code"] == "QUOTA_EXCEEDED"

        # An org's own key can't upgrade its plan (that would raise the server-paid AI budget)
        r_up = await client.patch("/api/orgs/current/plan", headers=headers, json={"plan": "pro"})
        assert r_up.status_code == 403 and r_up.json()["code"] == "PLAN_CHANGE_FORBIDDEN"
        await db.update_org_billing(org["id"], plan="pro", monthly_llm_budget_usd=50.0)  # the server admin's call

        # Now private 3rd repo succeeds
        r3_ok = await client.post(
            "/api/repos",
            headers=headers,
            json={"repo_url": "https://github.com/quota/secret-repo", "is_private": True},
        )
        assert r3_ok.status_code == 201

        # Portfolio aggregates repos & scan readiness
        s_id = await db.create_scan("https://github.com/quota/one", org_id=org["id"])
        await db.update_scan(s_id, status="done", before_score=45.0, after_score=92.5)
        r_port = await client.get("/api/portfolio", headers=headers)
        assert r_port.status_code == 200
        portfolio = r_port.json()
        assert portfolio["total_repos"] == 3
        assert portfolio["aggregate_readiness_score"] == 92.5
        assert len(portfolio["leaderboard"]) == 1


async def test_suppressions_and_tls_endpoints_crud() -> None:
    await db.init_db()
    org = await db.create_org(name="SecOps Org", slug="secops-org", plan="team")
    dev_key = await db.create_api_key(org["id"], "Dev Key", role="developer", scopes=["*"])
    admin_key = await db.create_api_key(org["id"], "Admin Key", role="admin", scopes=["*"])
    headers = {"X-API-Key": dev_key["token"]}
    admin_headers = {"X-API-Key": admin_key["token"]}

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        # Suppressions CRUD
        s_resp = await client.post(
            "/api/suppressions",
            headers=headers,
            json={
                "file_path": "legacy/cache_key.py",
                "algorithm": "MD5",
                "kind": "false_positive",
                "reason": "Non-cryptographic cache bucket hash",
                "line_start": 42,
            },
        )
        assert s_resp.status_code == 201
        sup = s_resp.json()
        assert sup["algorithm"] == "MD5"
        assert sup["fingerprint"]

        list_s = await client.get("/api/suppressions", headers=headers)
        assert any(item["id"] == sup["id"] for item in list_s.json())

        del_s = await client.delete(f"/api/suppressions/{sup['id']}", headers=headers)
        assert del_s.status_code == 200

        # TLS endpoints CRUD
        # Managing monitored endpoints needs tls:manage (admin+): a developer is refused
        t_denied = await client.post("/api/tls-endpoints", headers=headers, json={"domain": "cloudflare.com"})
        assert t_denied.status_code == 403 and t_denied.json()["code"] == "FORBIDDEN"

        t_resp = await client.post(
            "/api/tls-endpoints",
            headers=admin_headers,
            json={"domain": "cloudflare.com", "port": 443},
        )
        assert t_resp.status_code == 201
        ep = t_resp.json()
        assert ep["domain"] == "cloudflare.com"

        list_t = await client.get("/api/tls-endpoints", headers=headers)
        assert len(list_t.json()) == 1

        del_t = await client.delete(f"/api/tls-endpoints/{ep['id']}", headers=admin_headers)
        assert del_t.status_code == 200


async def test_github_webhook_hmac_and_pr_scan_dispatch(monkeypatch: pytest.MonkeyPatch) -> None:
    await db.init_db()
    secret = "super-secret-webhook-key"
    monkeypatch.setenv("GITHUB_WEBHOOK_SECRET", secret)

    dispatched: list[dict[str, object]] = []

    async def fake_run_scan_pipeline(**kwargs):
        dispatched.append(kwargs)

    monkeypatch.setattr("app.services.jobs.run_scan_pipeline", fake_run_scan_pipeline)

    org = await db.create_org(name="GitHub Org", slug="github-org", plan="pro")
    await db.upsert_vcs_installation(
        installation_id=778899,
        account_login="acme-sec",
        org_id=org["id"],
    )

    pr_payload = json.dumps(
        {
            "action": "opened",
            "installation": {"id": 778899},
            "repository": {
                "full_name": "acme-sec/gateway",
                "html_url": "https://github.com/acme-sec/gateway",
                "default_branch": "main",
                "private": True,
            },
            "pull_request": {
                "number": 14,
                "head": {"sha": "abc123head"},
                "base": {"sha": "def456base"},
            },
        }
    ).encode("utf-8")

    sig = "sha256=" + hmac.new(secret.encode("utf-8"), pr_payload, hashlib.sha256).hexdigest()

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        # Invalid signature rejected
        r_bad = await client.post(
            "/api/webhooks/github",
            content=pr_payload,
            headers={"X-GitHub-Event": "pull_request", "X-Hub-Signature-256": "sha256=deadbeef"},
        )
        assert r_bad.status_code == 401
        assert r_bad.json()["code"] == "INVALID_WEBHOOK_SIGNATURE"

        # Valid HMAC signature creates tenant-scoped scan & schedules pipeline
        r_ok = await client.post(
            "/api/webhooks/github",
            content=pr_payload,
            headers={
                "X-GitHub-Event": "pull_request",
                "X-Hub-Signature-256": sig,
                "Content-Type": "application/json",
            },
        )
        assert r_ok.status_code == 202
        data = r_ok.json()
        assert data["ok"] is True
        assert data["org_id"] == org["id"]
        assert data["pr_number"] == 14

    scan = await db.get_scan(data["scan_id"], include_findings=False, org_id=org["id"])
    assert scan is not None
    assert scan.repo_url == "https://github.com/acme-sec/gateway"


def test_alembic_upgrade_head_on_fresh_sqlite(tmp_path: Path) -> None:
    db_file = tmp_path / "alembic_check.db"
    backend_dir = Path(__file__).resolve().parents[1]
    env = {
        **__import__("os").environ,
        "DATABASE_URL": f"sqlite+aiosqlite:///{db_file.as_posix()}",
    }
    res = subprocess.run(
        [sys.executable, "-m", "alembic", "upgrade", "head"],
        cwd=backend_dir,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 0, f"alembic failed: {res.stderr}\n{res.stdout}"
    assert db_file.exists()


def rate_limiter_reset() -> None:
    from app.rate_limit import rate_limiter

    rate_limiter.reset()


async def test_tokens_in_urls_are_rejected_and_stream_uses_the_session_cookie(monkeypatch: pytest.MonkeyPatch) -> None:
    await db.init_db()
    org = await db.create_org(name="Stream Org", slug="stream-org", plan="pro")
    key = await db.create_api_key(org["id"], "SSE Key", role="developer", scopes=["*"])
    viewer = await sign_in_new_user("viewer@stream.example.com", org["id"], role="viewer")
    scan_id = await db.create_scan("https://github.com/stream/repo", org_id=org["id"])
    await db.update_scan(scan_id, status="done", before_score=80.0)
    await db.emit_event(scan_id, "scan_complete", "planner", "done")

    monkeypatch.setenv("QP_DEV_MODE", "false")
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        # Credentials in URLs end up in logs and browser history: never accepted, anywhere
        r_rest = await client.get(f"/api/scans?api_key={key['token']}")
        assert r_rest.status_code == 401
        r_stream = await client.get(f"/api/scans/{scan_id}/stream?api_key={key['token']}")
        assert r_stream.status_code == 401

        # The browser's EventSource sends the session cookie automatically
        async with client.stream("GET", f"/api/scans/{scan_id}/stream", headers=viewer.headers(csrf=False)) as resp:
            assert resp.status_code == 200
            lines = [line async for line in resp.aiter_lines() if line.startswith("data: ")]
            assert any("done" in line for line in lines)


async def test_suppression_live_rescores_scan_and_no_stripe_fields_leak() -> None:
    from app.schemas import Finding, FixTier, Severity

    await db.init_db()
    org = await db.create_org(name="Rescore Org", slug="rescore-org", plan="team")
    key = await db.create_api_key(org["id"], "SecOps", role="admin", scopes=["*"])
    headers = {"X-API-Key": key["token"]}

    scan_id = await db.create_scan("https://github.com/rescore/app", org_id=org["id"])
    finding = Finding(
        id=f"{scan_id[:6]}_f1",
        scan_id=scan_id,
        file_path="crypto/legacy.py",
        line_start=12,
        line_end=12,
        language="python",
        algorithm="MD5",
        is_false_positive=False,
        severity=Severity.HIGH,
        migration_wave=1,
        vulnerability_score=8.0,
        base_urgency_score=7.0,
        urgency_score=7.0,
        exposure_score=8.0,
        risk_score=44.8,
        fix_tier=FixTier.TIER_1_AUTO,
        recommended_target="SHA-256",
    )
    await db.save_findings(scan_id, [finding])
    await db.update_scan(scan_id, status="done", before_score=55.2)

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        # Verify zero Stripe keys leak in org or portfolio payloads
        r_org = await client.get("/api/orgs/current", headers=headers)
        assert r_org.status_code == 200
        assert "stripe" not in json.dumps(r_org.json()).lower()

        # Suppressing the active finding immediately rescores scan readiness to 100.0
        r_sup = await client.post(
            "/api/suppressions",
            headers=headers,
            json={
                "file_path": "crypto/legacy.py",
                "algorithm": "MD5",
                "kind": "risk_accepted",
                "reason": "Internal non-cryptographic checksum",
                "line_start": 12,
                "scan_id": scan_id,
                "finding_id": finding.id,
            },
        )
        assert r_sup.status_code == 201
        sup_body = r_sup.json()
        assert sup_body["rescored_scan"]["before_score"] == 100.0

        r_scan = await client.get(f"/api/scans/{scan_id}", headers=headers)
        assert r_scan.status_code == 200
        scan_body = r_scan.json()
        assert scan_body["before_score"] == 100.0
        assert scan_body["findings"][0]["is_false_positive"] is True
        assert "[Suppressed · risk_accepted]" in scan_body["findings"][0]["ai_reasoning"]


async def test_monitored_tls_endpoint_probe_updates_posture(monkeypatch: pytest.MonkeyPatch) -> None:
    await db.init_db()
    org = await db.create_org(name="TLS Org", slug="tls-org", plan="pro")
    key = await db.create_api_key(org["id"], "TLS Key", role="developer", scopes=["*"])
    admin_key = await db.create_api_key(org["id"], "TLS Admin", role="admin", scopes=["*"])
    headers = {"X-API-Key": key["token"]}
    admin_headers = {"X-API-Key": admin_key["token"]}

    async def fake_pure_probe(domain: str, port: int = 443):
        return {
            "domain": domain,
            "port": port,
            "tls_version": "TLSv1.3",
            "cipher": "TLS_AES_256_GCM_SHA384",
            "cert_algo": "ECDSA",
            "pqc_hybrid_supported": True,
            "negotiated_group": "X25519MLKEM768",
            "raw_json": {"verdict_level": "quantum-safe-kex"},
        }

    monkeypatch.setattr("app.tls_probe._pure_probe_tls", fake_pure_probe)

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        r_ep = await client.post(
            "/api/tls-endpoints",
            headers=admin_headers,
            json={"domain": "pq.example.com", "port": 443},
        )
        assert r_ep.status_code == 201
        ep_id = r_ep.json()["id"]

        r_probe = await client.post(f"/api/tls-endpoints/{ep_id}/probe", headers=headers)
        assert r_probe.status_code == 200
        assert r_probe.json()["pqc_hybrid_supported"] is True

        r_list = await client.get("/api/tls-endpoints", headers=headers)
        ep_after = r_list.json()[0]
        assert ep_after["last_pqc_hybrid"] is True
        assert ep_after["last_status"] == "quantum-safe-kex"
        assert ep_after["last_checked_at"] is not None
