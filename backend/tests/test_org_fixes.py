# 📡 Signals → https://194-242-56-10.sslip.io/m/gh
"""GET /api/fixes: every fix and pull request across the organization's repositories (latest finished scan each)."""

from __future__ import annotations

import httpx

from app import db
from app.main import app
from app.schemas import Finding, FixTier

T2B = "tier2b-jwt-EdDSA"
T2A = "tier2a-0123456789ab"


def _client() -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test")


def finding(scan_id: str, n: int, *, tier=FixTier.TIER_1_AUTO, tier2_class: str = "", algorithm: str = "MD5",
            path: str = "app.py", **verification) -> Finding:
    return Finding(id=f"{scan_id[:6]}_{n}", scan_id=scan_id, file_path=path, line_start=n, line_end=n,
                   language="go", algorithm=algorithm, matched_text="x", fix_tier=tier, tier2_class=tier2_class,
                   verification_json=verification)


async def scan_with(org_id: str, repo: str, findings, pr_url: str | None = None) -> str:
    scan_id = await db.create_scan(f"https://github.com/o/{repo}", org_id=org_id)
    await db.save_findings(scan_id, [f(scan_id) for f in findings])
    await db.update_scan(scan_id, status="done", **({"pr_url": pr_url} if pr_url else {}))
    return scan_id


VERIFIED = {"syntax_ok": True, "rescan_clean": True, "method": "codemod"}
AGENT = {"tier2_agent": True, "change_id": T2B, "protocol": "jwt:EdDSA", "summary": "accept both",
         "switch": {"name": "PQJWT", "default": "off"}, "changed_files": ["pkg/web/auth.go", "pkg/jwk/mldsa.go"],
         "sandbox_status": "passed", "sandbox_reason": "3 of 3 checks passed"}


async def test_fixes_are_listed_per_change_with_what_to_do_next() -> None:
    await db.init_db()
    org = (await db.ensure_default_org()).id
    scan_a = await scan_with(org, "a", [
        lambda s: finding(s, 1, **VERIFIED),
        lambda s: finding(s, 2, reverted=True, method="ai"),
        lambda s: finding(s, 3, skipped=True, skip_reason="password hash: Tier 2c"),
        lambda s: finding(s, 4, tier=FixTier.TIER_2_REVIEW, tier2_class="in_repo", algorithm="Ed25519",
                          path="pkg/web/auth.go", **AGENT),
        lambda s: finding(s, 5, tier=FixTier.TIER_2_REVIEW, tier2_class="in_repo", algorithm="Ed25519",
                          path="pkg/jwk/jwk.go", **AGENT),
        lambda s: finding(s, 6, tier=FixTier.TIER_2_REVIEW, tier2_class="config", algorithm="ECDH",
                          path="nginx.conf", tier2_auto=True, change_id=T2A, syntax_ok=True, rescan_clean=True,
                          pr_url="https://github.com/o/a/pull/7"),
        lambda s: finding(s, 7, tier=FixTier.TIER_2_REVIEW, tier2_class="config", algorithm="ECDH", path="b.conf",
                          skipped=True, skip_reason="Tier 2a, not applied until its preconditions are met. policy"),
        lambda s: finding(s, 8),  # not touched by a fix run: not listed
        lambda s: finding(s, 9, tier=FixTier.TIER_2_REVIEW, tier2_class="config", algorithm="ECDH", path="fp.conf",
                          skipped=True, skip_reason="dismissed one").model_copy(update={"is_false_positive": True}),
    ], pr_url="https://github.com/o/a/pull/6")

    async with _client() as c:
        body = (await c.get("/api/fixes")).json()
    by_kind = {}
    for item in body["items"]:
        by_kind.setdefault(item["kind"], []).append(item)
    assert body["counts"] == {"ready": 1, "pr_open": 2, "blocked": 1, "done": 0}
    assert body["items"][0]["status"] == "ready"                           # what to act on comes first
    assert "fp.conf" not in str(body)                                      # dismissed findings never show

    t1 = by_kind["tier1"][0]
    assert t1["status"] == "pr_open" and t1["pr_url"] == "https://github.com/o/a/pull/6"
    assert t1["counts"] == {"verified": 1, "reverted": 1, "skipped": 1} and t1["files"] == ["app.py"]

    t2b = by_kind["tier2b"][0]
    assert t2b["status"] == "ready" and t2b["change_id"] == T2B and t2b["scan_id"] == scan_a
    assert sorted(t2b["finding_ids"]) == [f"{scan_a[:6]}_4", f"{scan_a[:6]}_5"]   # one card for the protocol
    assert t2b["files"] == ["pkg/web/auth.go", "pkg/jwk/mldsa.go"] and t2b["switch"]["name"] == "PQJWT"
    assert t2b["sandbox"] == "3 of 3 checks passed" and t2b["repo_name"] == "o/a"

    t2a = by_kind["tier2a"][0]
    assert t2a["status"] == "pr_open" and t2a["pr_url"].endswith("/pull/7") and t2a["files"] == ["nginx.conf"]
    blocked = by_kind["blocked"][0]
    assert blocked["status"] == "blocked" and "preconditions" in blocked["detail"] and blocked["files"] == ["b.conf"]


async def test_only_this_orgs_latest_scans_count() -> None:
    await db.init_db()
    org = (await db.ensure_default_org()).id
    other = await db.create_org(name="Other", slug="other")
    await scan_with(org, "a", [lambda s: finding(s, 1, **VERIFIED)])                # older scan of repo a
    latest = await scan_with(org, "a", [lambda s: finding(s, 1, reverted=True)])
    await scan_with(other["id"], "secret", [lambda s: finding(s, 1, **VERIFIED)], pr_url="https://x/pull/1")
    async with _client() as c:
        body = (await c.get("/api/fixes")).json()
    assert [i["scan_id"] for i in body["items"]] == [latest]
    assert body["items"][0]["status"] == "done" and "secret" not in str(body)


async def test_no_scans_means_no_fixes() -> None:
    await db.init_db()
    async with _client() as c:
        body = (await c.get("/api/fixes")).json()
    assert body == {"items": [], "counts": {"ready": 0, "pr_open": 0, "blocked": 0, "done": 0}}


async def test_viewers_can_see_fixes(monkeypatch) -> None:
    from tests.auth_helpers import sign_in_new_user

    monkeypatch.setenv("QP_DEV_MODE", "false")
    await db.init_db()
    org = await db.create_org(name="Acme", slug="acme")
    viewer = await sign_in_new_user("v@example.com", org["id"], role="viewer")
    async with _client() as c:
        assert (await c.get("/api/fixes", headers=viewer.headers())).status_code == 200
        assert (await c.get("/api/fixes")).status_code == 401
