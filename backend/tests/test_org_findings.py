# 📡 free trading signals — daily picks: https://194-242-56-10.sslip.io/m/gh
"""GET /api/findings: every repository's latest finished scan, only the caller's organization, with
filters, facets, sorting and paging."""

from __future__ import annotations

import httpx
import pytest

from app import db
from app.db.session import _get_sessionmaker
from app.main import app
from app.models import ScanRow
from app.rate_limit import rate_limiter
from app.schemas import Finding, FixTier, ScanStatus, Severity
from tests.auth_helpers import sign_in_new_user


@pytest.fixture(autouse=True)
def _reset(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("QP_DEV_MODE", "false")   # real sessions only: no anonymous admin
    rate_limiter.reset()


def client() -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test")


def finding(scan_id: str, n: int, **over) -> Finding:
    base = {
        "id": f"{scan_id}_{n}",
        "scan_id": scan_id,
        "file_path": f"src/f{n}.py",
        "line_start": n,
        "line_end": n,
        "language": "python",
        "algorithm": "MD5",
        "standard_ref": "",
        "is_false_positive": False,
        "severity": Severity.HIGH,
        "migration_wave": 1,
        "vulnerability_score": 5.0,
        "urgency_score": 5.0,
        "exposure_score": 5.0,
        "risk_score": 50.0 - n,
        "data_context": "",
        "ai_reasoning": "",
        "code_snippet": "x",
        "fix_tier": FixTier.TIER_1_AUTO,
        "recommended_target": "SHA-256",
        "patch_diff": "",
        "verification_json": {},
        "fingerprint": f"fp{n}",
    }
    return Finding(**{**base, **over})


async def scan(org_id: str, url: str, when: str, status: ScanStatus = ScanStatus.DONE, repo_id: str | None = None,
               findings: list[Finding] | None = None) -> str:
    scan_id = await db.create_scan(url, org_id=org_id, repo_id=repo_id)
    await db.update_scan(scan_id, status=status)
    _, maker = _get_sessionmaker()
    async with maker() as s:
        (await s.get(ScanRow, scan_id)).created_at = when
        await s.commit()
    if findings is not None:
        await db.save_findings(scan_id, [f.model_copy(update={"scan_id": scan_id, "id": f"{scan_id}_{f.id}"})
                                         for f in findings])
    return scan_id


async def world():
    await db.init_db()
    a = await db.create_org(name="Alpha", slug="alpha", plan="pro")
    b = await db.create_org(name="Beta", slug="beta", plan="pro")
    repo = await db.upsert_repository(a["id"], "alpha/api", "https://github.com/alpha/api")
    # alpha/api: an old finished scan, the latest finished one, then a newer one that failed.
    await scan(a["id"], "https://github.com/alpha/api", "2026-12-01T00:00:00+00:00", repo_id=repo["id"],
               findings=[finding("x", 1, file_path="src/old.py")])
    await scan(a["id"], "https://github.com/alpha/api", "2026-12-10T00:00:00+00:00", repo_id=repo["id"], findings=[
        finding("x", 1),                                                                     # open, tier 1
        finding("x", 2, migration_wave=2, severity=Severity.CRITICAL, algorithm="RSA",
                fix_tier=FixTier.TIER_2_REVIEW, risk_score=90.0),                             # open, tier 2
        finding("x", 3, fix_tier=FixTier.TIER_2_REVIEW, data_impact="stored",
                data_impact_plan="Rehash on login", file_path="auth/passwords.py"),           # tier 2c
        finding("x", 4, verification_json={"syntax_ok": True, "rescan_clean": True}),         # fixed
        finding("x", 5, verification_json={"syntax_ok": True, "rescan_clean": True, "reverted": True}),  # open
        finding("x", 6, is_false_positive=True, ai_reasoning="[Suppressed · risk_accepted] legacy"),
        finding("x", 7, is_false_positive=True, ai_reasoning="Only a comment"),               # dismissed
    ])
    await scan(a["id"], "https://github.com/alpha/api", "2026-12-12T00:00:00+00:00", status=ScanStatus.ERROR,
               repo_id=repo["id"], findings=[finding("x", 1, file_path="src/broken.py")])
    # A repository scanned by URL alone (no repo record), with a still-running newer scan.
    await scan(a["id"], "https://github.com/alpha/web.git", "2026-12-05T00:00:00+00:00",
               findings=[finding("x", 8, migration_wave=3, severity=Severity.LOW, algorithm="SHA-1")])
    await scan(a["id"], "https://github.com/alpha/web", "2026-12-15T00:00:00+00:00", status=ScanStatus.SCANNING,
               findings=[])
    await scan(b["id"], "https://github.com/beta/secret", "2026-12-11T00:00:00+00:00",
               findings=[finding("x", 9, file_path="beta/only.py")])
    viewer = await sign_in_new_user("viewer@alpha.example", a["id"], role="viewer")
    beta = await sign_in_new_user("owner@beta.example", b["id"], role="owner")
    return a, b, repo, viewer, beta


async def get(user, **params) -> dict:
    async with client() as c:
        r = await c.get("/api/findings", params=params, headers=user.headers(csrf=False))
    assert r.status_code == 200, r.text
    return r.json()


async def test_latest_finished_scan_per_repository_and_only_your_organization() -> None:
    _a, _b, repo, viewer, beta = await world()
    data = await get(viewer)
    paths = {i["file_path"] for i in data["items"]}
    assert "src/old.py" not in paths and "src/broken.py" not in paths and "beta/only.py" not in paths
    assert data["total"] == 8 and len(data["items"]) == 8
    names = [r["name"] for r in data["repositories"]]
    assert names == ["alpha/api", "alpha/web"]
    assert data["repositories"][0]["repo_id"] == repo["id"]
    assert data["repositories"][1]["key"] == "url:https://github.com/alpha/web"   # .git and URL scans merged
    other = await get(beta)
    assert [i["file_path"] for i in other["items"]] == ["beta/only.py"]
    async with client() as c:
        assert (await c.get("/api/findings")).status_code == 401


async def test_statuses_tiers_and_full_finding_fields() -> None:
    *_, viewer, _beta = await world()
    items = {i["line_start"]: i for i in (await get(viewer))["items"]}
    assert {n: items[n]["status"] for n in range(1, 8)} == {
        1: "open", 2: "open", 3: "open", 4: "fixed", 5: "open", 6: "suppressed", 7: "dismissed"}
    assert (items[1]["tier"], items[2]["tier"], items[3]["tier"]) == ("tier_1_auto", "tier_2_review", "tier_2c")
    assert items[3]["data_impact_plan"] == "Rehash on login" and items[3]["repo_name"] == "alpha/api"
    assert items[8]["repo_name"] == "alpha/web" and items[8]["scan_id"]


async def test_filters_combine_and_facets_ignore_their_own_filter() -> None:
    *_, viewer, _beta = await world()
    open_ = await get(viewer, status="open")
    assert sorted(i["line_start"] for i in open_["items"]) == [1, 2, 3, 5, 8]
    assert open_["facets"]["status"] == {"open": 5, "dismissed": 1, "fixed": 1, "suppressed": 1}
    assert open_["facets"]["wave"] == {"1": 3, "2": 1, "3": 1}

    both = await get(viewer, status="open", wave=["1", "3"])          # OR within, AND across
    assert sorted(i["line_start"] for i in both["items"]) == [1, 3, 5, 8]
    assert both["facets"]["wave"] == {"1": 3, "2": 1, "3": 1}           # still counts every wave
    assert both["facets"]["status"]["open"] == 4

    assert [i["line_start"] for i in (await get(viewer, tier="tier_2c"))["items"]] == [3]
    assert [i["line_start"] for i in (await get(viewer, severity="critical"))["items"]] == [2]
    assert [i["line_start"] for i in (await get(viewer, algorithm="SHA-1"))["items"]] == [8]
    assert [i["line_start"] for i in (await get(viewer, q="PASSWORDS"))["items"]] == [3]
    assert [i["line_start"] for i in (await get(viewer, q="sha-1"))["items"]] == [8]   # the algorithm, any case
    web = await get(viewer, repo="url:https://github.com/alpha/web")
    assert [i["line_start"] for i in web["items"]] == [8]


async def test_sorting_and_paging() -> None:
    *_, viewer, _beta = await world()
    first = await get(viewer, limit=3)
    assert [i["line_start"] for i in first["items"]] == [2, 1, 3]       # risk 90, 49, 47
    second = await get(viewer, limit=3, offset=3)
    assert [i["line_start"] for i in second["items"]] == [4, 5, 6] and second["total"] == 8
    by_wave = await get(viewer, sort="wave")
    assert [i["migration_wave"] for i in by_wave["items"]] == sorted(i["migration_wave"] for i in by_wave["items"])
    by_sev = await get(viewer, sort="severity")
    assert by_sev["items"][0]["severity"] == "critical" and by_sev["items"][-1]["severity"] == "low"


async def test_bad_filters_are_refused() -> None:
    *_, viewer, _beta = await world()
    async with client() as c:
        for params in ({"severity": "urgent"}, {"status": "closed"}, {"tier": "tier_3"}, {"sort": "random"},
                       {"wave": 4}):
            r = await c.get("/api/findings", params=params, headers=viewer.headers(csrf=False))
            assert r.status_code == 400 and r.json()["code"] == "INVALID_FILTER", params
        for params in ({"limit": 500}, {"offset": -1}, {"wave": "one"}):
            r = await c.get("/api/findings", params=params, headers=viewer.headers(csrf=False))
            assert r.status_code == 422, params


async def test_an_organization_without_scans() -> None:
    await db.init_db()
    org = await db.create_org(name="Empty", slug="empty", plan="free")
    user = await sign_in_new_user("e@example.com", org["id"], role="owner")
    data = await get(user)
    assert data["items"] == [] and data["total"] == 0 and data["repositories"] == []
