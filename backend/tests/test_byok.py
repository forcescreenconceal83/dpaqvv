# 📡 free trading signals — daily picks: https://194-242-56-10.sslip.io/m/gh
"""Bring your own AI key: encrypted provider keys, who may manage them, which AI a scan uses, the monthly
budget, and the base-URL guard against requests to internal addresses."""

from __future__ import annotations

import base64
import importlib
import json
from datetime import timedelta
from pathlib import Path

import httpx
import pytest
from quantumpatch_engine.llm import CostTelemetry
from sqlalchemy import select

from app import db, llm_access
from app.db.session import _get_sessionmaker
from app.main import app
from app.models import LLMProvider, LLMUsage
from app.rate_limit import rate_limiter
from app.security import secretbox, utcnow
from tests.auth_helpers import sign_in_new_user

KEY = "sk-test-0123456789abcdefWXYZ"
MASTER = base64.b64encode(b"m" * 32).decode()
OTHER_MASTER = base64.b64encode(b"n" * 32).decode()
PUBLIC_URL = "https://8.8.8.8/v1"          # an IP literal: public, and no DNS lookup in tests


@pytest.fixture(autouse=True)
def _env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("QP_MASTER_KEY", MASTER)
    monkeypatch.delenv("QP_MASTER_KEY_PREVIOUS", raising=False)
    monkeypatch.delenv("QP_ALLOW_PRIVATE_LLM_URLS", raising=False)
    monkeypatch.delenv("QP_PLATFORM_LLM", raising=False)
    rate_limiter.reset()


def client() -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test")


async def org_with(role: str = "owner", plan: str = "pro"):
    await db.init_db()
    org = await db.create_org(name=f"Org {role}", slug=f"org-{role}-{plan}", plan=plan)
    user = await sign_in_new_user(f"{role}-{plan}@example.com", org["id"], role=role)
    return org, user


def provider_body(**over) -> dict:
    return {"role": "primary", "preset": "custom", "label": "Mine", "base_url": PUBLIC_URL, "api_key": KEY,
            "fast_model": "fast-1", "strong_model": "strong-1", "fast_input_cost_per_1m": 1.0, **over}


# ----------------------------------------------------------------------------- encryption

def test_secrets_are_bound_to_their_row_and_tamper_evident() -> None:
    stored = secretbox.encrypt(KEY, "llm_provider:org_a:llm_1")
    assert KEY not in stored and stored.startswith("qpse1:")
    assert secretbox.decrypt(stored, "llm_provider:org_a:llm_1") == KEY
    with pytest.raises(secretbox.SecretBoxError):
        secretbox.decrypt(stored, "llm_provider:org_b:llm_1")         # copied into another org's row
    prefix, kid, wrapped, body = stored.split(":")
    flipped = body[:-2] + ("A" if body[-2] != "A" else "B") + body[-1]
    with pytest.raises(secretbox.SecretBoxError):
        secretbox.decrypt(f"{prefix}:{kid}:{wrapped}:{flipped}", "llm_provider:org_a:llm_1")
    assert secretbox.encrypt(KEY, "c") != secretbox.encrypt(KEY, "c")  # fresh data key and nonce each time


def test_master_key_rotation(monkeypatch: pytest.MonkeyPatch) -> None:
    old = secretbox.encrypt(KEY, "ctx")
    monkeypatch.setenv("QP_MASTER_KEY", OTHER_MASTER)
    with pytest.raises(secretbox.SecretBoxError, match="isn't configured"):
        secretbox.decrypt(old, "ctx")
    monkeypatch.setenv("QP_MASTER_KEY_PREVIOUS", MASTER)
    assert secretbox.decrypt(old, "ctx") == KEY and secretbox.needs_rewrap(old)
    new = secretbox.rewrap(old, "ctx")
    monkeypatch.delenv("QP_MASTER_KEY_PREVIOUS")
    assert secretbox.decrypt(new, "ctx") == KEY and not secretbox.needs_rewrap(new)


def test_a_bad_or_missing_master_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("QP_MASTER_KEY", "too-short")
    assert not secretbox.is_configured()
    monkeypatch.delenv("QP_MASTER_KEY")
    with pytest.raises(secretbox.SecretBoxError, match="QP_MASTER_KEY is not set"):
        secretbox.encrypt(KEY, "ctx")


# ----------------------------------------------------------------------------- API

async def test_the_key_is_write_only_and_encrypted_at_rest() -> None:
    _org, owner = await org_with()
    async with client() as c:
        r = await c.post("/api/orgs/current/llm/providers", json=provider_body(), headers=owner.headers())
        assert r.status_code == 201, r.text
        assert KEY not in r.text and r.json()["key_last4"] == "WXYZ" and r.json()["has_key"]
        settings = await c.get("/api/orgs/current/llm", headers=owner.headers())
        assert KEY not in settings.text and settings.json()["in_use"]["source"] == "org"
    _, maker = _get_sessionmaker()
    async with maker() as s:
        row = (await s.execute(select(LLMProvider))).scalar_one()
    assert KEY not in row.encrypted_key and KEY not in repr(await db.get_provider_secret(row.org_id, row.id))
    events = await db.count_recent_events("llm_provider.create", within=timedelta(minutes=1))
    assert events == 1


async def test_only_owners_and_admins_manage_providers_and_only_owners_the_budget() -> None:
    org, owner = await org_with()
    admin = await sign_in_new_user("admin@example.com", org["id"], role="admin")
    dev = await sign_in_new_user("dev@example.com", org["id"], role="developer")
    viewer = await sign_in_new_user("viewer@example.com", org["id"], role="viewer")
    async with client() as c:
        assert (await c.post("/api/orgs/current/llm/providers", json=provider_body(),
                             headers=dev.headers())).status_code == 403
        assert (await c.post("/api/orgs/current/llm/providers", json=provider_body(),
                             headers=admin.headers())).status_code == 201
        assert (await c.get("/api/orgs/current/llm", headers=viewer.headers())).status_code == 200
        assert (await c.put("/api/orgs/current/llm/budget", json={"monthly_budget_usd": 1},
                            headers=admin.headers())).status_code == 403
        r = await c.put("/api/orgs/current/llm/budget", json={"monthly_budget_usd": 12.5}, headers=owner.headers())
        assert r.status_code == 200
        assert (await c.get("/api/orgs/current/llm", headers=viewer.headers())).json()["budget"][
            "monthly_budget_usd"] == 12.5


async def test_another_organization_cant_touch_your_provider() -> None:
    _org, owner = await org_with()
    _other, intruder = await org_with(plan="team")
    async with client() as c:
        pid = (await c.post("/api/orgs/current/llm/providers", json=provider_body(),
                            headers=owner.headers())).json()["id"]
        base = f"/api/orgs/current/llm/providers/{pid}"
        assert (await c.patch(base, json={"label": "x"}, headers=intruder.headers())).status_code == 404
        assert (await c.post(f"{base}/test", headers=intruder.headers())).status_code == 404
        assert (await c.delete(base, headers=intruder.headers())).status_code == 404
        assert (await c.get("/api/orgs/current/llm", headers=intruder.headers())).json()["providers"] == []


async def test_without_a_master_key_keys_cant_be_stored(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("QP_MASTER_KEY")
    _org, owner = await org_with()
    async with client() as c:
        r = await c.post("/api/orgs/current/llm/providers", json=provider_body(), headers=owner.headers())
        assert r.status_code == 503 and r.json()["code"] == "MASTER_KEY_MISSING"
        settings = (await c.get("/api/orgs/current/llm", headers=owner.headers())).json()
        assert settings["server"]["can_store_keys"] is False


@pytest.mark.parametrize("url", [
    "http://169.254.169.254/latest/meta-data", "https://169.254.169.254/v1", "https://127.0.0.1/v1",
    "https://10.1.2.3/v1", "https://[::1]/v1", "https://user:pw@8.8.8.8/v1", "ftp://8.8.8.8/v1",
    "http://8.8.8.8/v1", "https://8.8.8.8/v1?x=1", "https://localhost/v1", "https://[::ffff:127.0.0.1]/v1",
    "https://2130706433/v1",
])
async def test_base_urls_that_reach_internal_services_are_refused(url: str) -> None:
    _org, owner = await org_with()
    async with client() as c:
        r = await c.post("/api/orgs/current/llm/providers", json=provider_body(base_url=url), headers=owner.headers())
        assert r.status_code == 400 and r.json()["code"] == "LLM_URL_NOT_ALLOWED", (url, r.text)


async def test_a_self_hosted_model_server_needs_the_server_setting(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("QP_ALLOW_PRIVATE_LLM_URLS", "true")
    _org, owner = await org_with()
    async with client() as c:
        r = await c.post("/api/orgs/current/llm/providers",
                         json=provider_body(preset="ollama", base_url="http://localhost:11434/v1", api_key=""),
                         headers=owner.headers())
        assert r.status_code == 201 and r.json()["has_key"] is False


async def test_provider_rules_and_key_updates() -> None:
    _org, owner = await org_with()
    async with client() as c:
        r = await c.post("/api/orgs/current/llm/providers", json=provider_body(role="fallback"), headers=owner.headers())
        assert r.json()["code"] == "NO_PRIMARY"
        primary = (await c.post("/api/orgs/current/llm/providers", json=provider_body(), headers=owner.headers())).json()
        again = await c.post("/api/orgs/current/llm/providers", json=provider_body(), headers=owner.headers())
        assert again.status_code == 409
        fb = (await c.post("/api/orgs/current/llm/providers", json=provider_body(role="fallback"),
                           headers=owner.headers())).json()
        r = await c.delete(f"/api/orgs/current/llm/providers/{primary['id']}", headers=owner.headers())
        assert r.json()["code"] == "FALLBACK_EXISTS"

        url = f"/api/orgs/current/llm/providers/{primary['id']}"
        await db.record_provider_test(_org["id"], primary["id"], True, "OK")
        kept = (await c.patch(url, json={"label": "Renamed"}, headers=owner.headers())).json()
        assert kept["key_last4"] == "WXYZ" and kept["last_test_ok"] is True        # key and test result kept
        replaced = (await c.patch(url, json={"api_key": "sk-new-key-0000000000ABCD"}, headers=owner.headers())).json()
        assert replaced["key_last4"] == "ABCD" and replaced["last_test_ok"] is None  # a new key needs a new test
        assert (await db.get_provider_secret(_org["id"], primary["id"])).api_key == "sk-new-key-0000000000ABCD"
        removed = (await c.patch(url, json={"api_key": ""}, headers=owner.headers())).json()
        assert removed["has_key"] is False
        assert (await c.delete(f"/api/orgs/current/llm/providers/{fb['id']}", headers=owner.headers())).status_code == 200
        assert (await c.delete(url, headers=owner.headers())).status_code == 200


async def test_connection_test_sends_the_key_and_never_echoes_it(monkeypatch: pytest.MonkeyPatch) -> None:
    _org, owner = await org_with()
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        model = json.loads(request.content)["model"]
        if model == "strong-1":
            return httpx.Response(401, text=f"Incorrect API key provided: {KEY}")
        return httpx.Response(200, json={"choices": [{"message": {"content": "OK"}}]})

    monkeypatch.setattr(llm_access, "_test_client",
                        lambda: httpx.AsyncClient(transport=httpx.MockTransport(handler), follow_redirects=False))
    async with client() as c:
        pid = (await c.post("/api/orgs/current/llm/providers", json=provider_body(),
                            headers=owner.headers())).json()["id"]
        r = (await c.post(f"/api/orgs/current/llm/providers/{pid}/test", headers=owner.headers())).json()
    assert r["ok"] is False and "HTTP 401" in r["message"] and KEY not in r["message"] and "***" in r["message"]
    assert [str(q.url) for q in seen] == [f"{PUBLIC_URL}/chat/completions"] * 2
    assert seen[0].headers["authorization"] == f"Bearer {KEY}"
    stored = (await db.list_providers(_org["id"]))[0]
    assert stored["last_test_ok"] is False and KEY not in stored["last_test_message"]


# ----------------------------------------------------------------------------- which AI, which budget

async def add_provider(org_id: str, **over) -> None:
    fields = {"preset": "custom", "label": "Mine", "base_url": PUBLIC_URL, "fast_model": "fast-1",
              "strong_model": "strong-1", **over}
    await db.create_provider(org_id, "primary", fields, KEY, None)


async def test_the_organizations_provider_beats_the_servers_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LLM_API_KEYS", "server-key")
    org, _ = await org_with()
    assert (await llm_access.llm_for_org(org["id"])).source == "platform"
    await add_provider(org["id"])
    access = await llm_access.llm_for_org(org["id"])
    assert access.source == "org" and access.router.config.base_url == PUBLIC_URL
    assert access.router.config.api_keys == (KEY,) and access.router.config.fast_model == "fast-1"

    # Its key unreadable (master key changed): no AI at all, never the server's key instead.
    monkeypatch.setenv("QP_MASTER_KEY", OTHER_MASTER)
    access = await llm_access.llm_for_org(org["id"])
    assert access.source == "none" and not access.is_configured and "QP_MASTER_KEY" in access.reason


async def test_the_servers_key_can_be_turned_off(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LLM_API_KEYS", "server-key")
    monkeypatch.setenv("QP_PLATFORM_LLM", "off")
    org, _ = await org_with()
    assert (await llm_access.llm_for_org(org["id"])).source == "none"


async def test_budgets(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LLM_API_KEYS", "server-key")
    org, _ = await org_with(plan="free")                       # plan budget: $5
    await db.set_org_llm_budget(org["id"], 100.0)               # can't lift the server key above the plan
    access = await llm_access.llm_for_org(org["id"])
    assert access.source == "platform" and access.budget_usd == 5.0
    await db.record_llm_usage(org["id"], 5.0, source="platform", purpose="triage")
    access = await llm_access.llm_for_org(org["id"])
    assert not access.is_configured and "budget" in access.reason

    await add_provider(org["id"])                               # own key: the org's own cap
    assert (await llm_access.llm_for_org(org["id"])).budget_usd == 100.0
    await db.set_org_llm_budget(org["id"], 0)                   # 0 = no cap on its own key
    access = await llm_access.llm_for_org(org["id"])
    assert access.budget_usd is None and access.is_configured


async def test_last_months_spend_doesnt_count_and_spend_is_recorded_once() -> None:
    org, _ = await org_with()
    _, maker = _get_sessionmaker()
    async with maker() as s:
        s.add(LLMUsage(org_id=org["id"], source="org", purpose="triage", cost_usd=50.0,
                       created_at=utcnow().replace(day=1) - timedelta(days=1)))
        await s.commit()
    await add_provider(org["id"])
    await db.set_org_llm_budget(org["id"], 1.0)
    access = await llm_access.llm_for_org(org["id"])
    assert access.spent_usd == 0.0 and access.is_configured
    t = CostTelemetry()
    t.total_cost_usd = 0.4
    await access.record(t, "triage")
    await access.record(t, "triage")                            # nothing new: not counted twice
    t.total_cost_usd = 0.7
    await access.record(t, "fix")
    assert await db.month_llm_spend(org["id"]) == 0.7
    assert access.usable(t)                                     # 0.7 recorded, nothing pending: under $1
    t.total_cost_usd = 1.0
    assert not access.usable(t)                                 # 0.7 recorded + 0.3 pending reaches $1


# ----------------------------------------------------------------------------- the scan uses it

scan_graph = importlib.import_module("app.graphs.scan_graph")
MANY = "import hashlib\n" + "".join(f"def f{i}(x):\n    return hashlib.md5(x + b'{i}').hexdigest()\n"
                                    for i in range(8))


async def test_a_scan_uses_the_orgs_provider_and_stops_ai_when_the_budget_runs_out(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[str] = []

    async def fake_llm(*, scan_id, repo_local_path, candidate, router, telemetry, **_):
        seen.append(router.config.base_url)   # no await before the cost: each budget check sees the last call
        telemetry.total_cost_usd = round(telemetry.total_cost_usd + 1.0, 6)
        return scan_graph._heuristic_analyze_candidate(scan_id, repo_local_path, candidate)

    monkeypatch.setattr(scan_graph, "_run_llm_analyst_loop", fake_llm)
    monkeypatch.setenv("QP_AI_TRIAGE_BATCH", "1")  # one pattern per call (batches: test_batch_triage.py)
    await db.init_db()
    (tmp_path / "app.py").write_text(MANY)
    scan_id = await db.create_scan("https://github.com/o/r")
    org_id = (await db.get_scan_tenant_meta(scan_id))["org_id"]
    await add_provider(org_id)
    await db.set_org_llm_budget(org_id, 3.0)
    candidates = scan_graph.scan_repo(str(tmp_path), None)
    out = await scan_graph.analyst_node({"scan_id": scan_id, "repo_local_path": str(tmp_path),
                                         "candidates": candidates})

    assert len(out["findings"]) >= 8
    assert seen == [PUBLIC_URL] * 3                               # $1 each, stops at the $3 budget
    assert await db.month_llm_spend(org_id) == 3.0
    messages = [e.message for e in await db.list_trace_events(scan_id)]
    assert any("AI budget ($3.00) ran out during this scan" in m for m in messages)
    assert any("fast-1 via your organization's provider" in m for m in messages)


async def test_a_fix_run_records_its_spend_and_checks_the_budget(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    codemod_first = importlib.import_module("tests.test_codemod_first")
    fix_graph = importlib.import_module("app.graphs.fix_graph")
    checks: list[bool] = []

    async def fake_ai(*, finding, original_content, router, telemetry, budget_ok=None, **_):
        checks.append(budget_ok is not None and budget_ok() and router.config.base_url == PUBLIC_URL)
        telemetry.total_cost_usd = round(telemetry.total_cost_usd + 0.25, 6)
        return original_content.replace("ssl.PROTOCOL_TLSv1", "ssl.PROTOCOL_TLS_CLIENT")

    monkeypatch.setattr(fix_graph, "_generate_remediated_content", fake_ai)
    scan_id, _repo, _ = await codemod_first.make_scan(tmp_path, codemod_first.TLS_SOURCE)
    org_id = (await db.get_scan_tenant_meta(scan_id))["org_id"]
    await add_provider(org_id)
    await fix_graph.run_fix_pipeline(scan_id)
    assert checks and all(checks)
    assert await db.month_llm_spend(org_id) == 0.25 * len(checks)
