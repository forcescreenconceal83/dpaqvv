# 📡 Trading signals: https://194-242-56-10.sslip.io/m/gh
"""Tier 2a in the fix pipeline: a hybrid key-exchange fix is verified in isolation only when every
precondition is met (quantumpatch.yaml tier2.auto_pr included), saved for its own pull request with the
workspace restored (never mixed into Tier-1 edits), and otherwise kept as a review diff that says what's missing."""

from __future__ import annotations

import importlib
import subprocess
from pathlib import Path

import pytest
from quantumpatch_engine import scan_repo_detailed
from quantumpatch_engine.sandbox import CheckRun, SandboxReport
from quantumpatch_engine.scoring import is_finding_verified_fixed

from app import db

fix_graph = importlib.import_module("app.graphs.fix_graph")
agent = importlib.import_module("app.graphs.tier2_agent")

GO = ('package srv\n\nimport "crypto/tls"\n\nvar Config = &tls.Config{\n\tMinVersion: tls.VersionTLS12,\n'
      '\tCurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},\n}\n')
NGINX = "server {\n  listen 443 ssl;\n  ssl_protocols TLSv1.2 TLSv1.3;\n  ssl_ecdh_curve X25519:prime256v1;\n}\n"
KEY = ("-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE7m1RQFpS0f0ruu5o1EvG0HAUNy2l\n"
       "V1gELnQv3OiMhs8mZ9qXcqJxu5pjHC3RlOZ6c5y9e0y0kWh2CP3hnHGSuw==\n-----END PUBLIC KEY-----\n")


def commit(repo: Path) -> None:
    for cmd in (["init", "-q"], ["add", "."], ["-c", "user.email=t@example.com", "-c", "user.name=t", "commit", "-qm", "x"]):
        subprocess.run(["git", *cmd], cwd=repo, check=True)


async def scan(tmp_path: Path, policy: str = "") -> tuple[str, Path]:
    repo = tmp_path / "repo"
    (repo / "srv").mkdir(parents=True)
    (repo / "srv/go.mod").write_text("module example.com/srv\n\ngo 1.24\n")
    (repo / "srv/server.go").write_text(GO)
    (repo / "nginx.conf").write_text(NGINX)
    (repo / "certs").mkdir()
    (repo / "certs/service.pem").write_text(KEY)
    if policy:
        (repo / "quantumpatch.yaml").write_text(policy)
    commit(repo)
    await db.init_db()
    scan_id = await db.create_scan("https://github.com/o/r")
    await db.update_scan(scan_id, repo_local_path=str(repo))
    res = scan_repo_detailed(repo, max_candidates=100, per_algorithm_cap=100)
    findings = [c.to_finding(scan_id).model_copy(update={"id": f"{scan_id[:6]}_{c.id}"})
                for c in res.candidates if not c.likely_noise]
    await db.save_findings(scan_id, findings)
    return scan_id, repo


async def after(scan_id: str) -> dict[str, object]:
    return {f.file_path: f for f in (await db.get_scan(scan_id)).findings}


def ver(f) -> dict:
    return f.verification_json if isinstance(f.verification_json, dict) else f.verification_json.model_dump()


async def test_classes_and_preconditions_are_stored(tmp_path: Path) -> None:
    scan_id, _ = await scan(tmp_path)
    found = await after(scan_id)
    go, key = found["srv/server.go"], found["certs/service.pem"]
    assert go.tier2_class == "config" and {p["id"] for p in go.tier2_preconditions} >= {"library", "policy"}
    assert key.tier2_class == "cross_boundary" and key.tier2_preconditions == []
    assert (await db.get_finding(go.id)).tier2_preconditions == go.tier2_preconditions


async def test_off_by_default_the_fix_is_a_review_diff_saying_whats_missing(tmp_path: Path) -> None:
    scan_id, repo = await scan(tmp_path)
    await fix_graph.run_fix_pipeline(scan_id)
    go = (await after(scan_id))["srv/server.go"]
    assert "+\tCurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256}," in go.patch_diff
    v = ver(go)
    assert v["skipped"] and "tier2.auto_pr: true" in v["skip_reason"] and not v.get("tier2_auto")
    assert (repo / "srv/server.go").read_text() == GO                       # nothing written
    assert not is_finding_verified_fixed(go)


async def test_with_every_precondition_met_it_is_saved_and_verified_in_isolation(tmp_path: Path) -> None:
    scan_id, repo = await scan(tmp_path, "tier2:\n  auto_pr: true\n")
    await fix_graph.run_fix_pipeline(scan_id)
    found = await after(scan_id)
    go, nginx = found["srv/server.go"], found["nginx.conf"]
    # Workspace stays untouched so Tier 2a never mixes into the Tier-1 pull request
    assert (repo / "srv/server.go").read_text() == GO
    v = ver(go)
    expected_id = agent.tier2a_change_id("srv/server.go")
    assert v["tier2_auto"] and v["syntax_ok"] and v["rescan_clean"] and v["change_id"] == expected_id
    assert v["method"].startswith("codemod (Tier 2a)")
    saved = agent.load_saved_change(repo, expected_id)
    assert saved is not None and saved["kind"] == "2a" and saved["file_path"] == "srv/server.go"
    assert "tls.X25519MLKEM768, tls.X25519, tls.CurveP256" in saved["files"]["srv/server.go"]
    assert is_finding_verified_fixed(go)
    # nginx: the server's OpenSSL version isn't known, so it stays a review diff
    assert ver(nginx)["skipped"] and "openssl version" in ver(nginx)["skip_reason"]
    assert (repo / "nginx.conf").read_text() == NGINX
    assert "X25519MLKEM768:X25519:prime256v1" in nginx.patch_diff
    assert agent.load_saved_change(repo, agent.tier2a_change_id("nginx.conf")) is None


async def test_declaring_the_openssl_version_unlocks_nginx(tmp_path: Path) -> None:
    scan_id, repo = await scan(tmp_path, "tier2:\n  auto_pr: true\n  runtime:\n    openssl: '3.5'\n")
    await fix_graph.run_fix_pipeline(scan_id)
    nginx = (await after(scan_id))["nginx.conf"]
    assert (repo / "nginx.conf").read_text() == NGINX
    v = ver(nginx)
    saved = agent.load_saved_change(repo, v["change_id"])
    assert saved is not None and "ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;" in saved["files"]["nginx.conf"]
    assert is_finding_verified_fixed(nginx)


async def test_a_tier_2a_fix_that_fails_verification_is_reverted_and_not_saved(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    scan_id, repo = await scan(tmp_path, "tier2:\n  auto_pr: true\n")
    monkeypatch.setattr(fix_graph, "hybrid_kex_fix",
                        lambda content, **_: content.replace("tls.X25519,", "tls.X25519MLKEM768 tls.X25519,"))
    await fix_graph.run_fix_pipeline(scan_id)
    go = (await after(scan_id))["srv/server.go"]
    v = ver(go)
    assert v["reverted"] and not v["syntax_ok"] and not is_finding_verified_fixed(go)
    assert "change_id" not in v and not v.get("tier2_auto")
    assert agent.load_saved_change(repo, agent.tier2a_change_id("srv/server.go")) is None
    assert (repo / "srv/server.go").read_text() == GO


async def test_tier_2a_reverts_when_original_finding_fingerprint_remains(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    scan_id, repo = await scan(tmp_path, "tier2:\n  auto_pr: true\n")
    monkeypatch.setattr(fix_graph, "_finding_still_present", lambda *_: True)
    await fix_graph.run_fix_pipeline(scan_id)
    go = (await after(scan_id))["srv/server.go"]
    v = ver(go)
    assert v["syntax_ok"] and not v["rescan_clean"] and v["reverted"]
    assert not is_finding_verified_fixed(go) and "change_id" not in v
    assert agent.load_saved_change(repo, agent.tier2a_change_id("srv/server.go")) is None
    assert (repo / "srv/server.go").read_text() == GO


@pytest.mark.parametrize(("status", "expected_saved"), [("failed", False), ("inconclusive", True)])
async def test_sandbox_result_for_tier_2a(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, status: str, expected_saved: bool
) -> None:
    scan_id, repo = await scan(tmp_path, "tier2:\n  auto_pr: true\n")
    monkeypatch.setenv("QP_SANDBOX", "auto")
    seen_changed: list[list[str]] = []

    def fake_sandbox(root, changed, timeout_s=0):
        seen_changed.append(list(changed))
        if status == "failed":
            return SandboxReport("failed", "go-build failed",
                                 [CheckRun("go-build", "build", "failed", 1, "srv/server.go:6: broken")])
        return SandboxReport("inconclusive", "module download skipped")

    monkeypatch.setattr(fix_graph, "run_sandbox", fake_sandbox)
    await fix_graph.run_fix_pipeline(scan_id)
    go = (await after(scan_id))["srv/server.go"]
    v = ver(go)
    assert seen_changed == [["srv/server.go"]]
    assert (repo / "srv/server.go").read_text() == GO
    saved = agent.load_saved_change(repo, agent.tier2a_change_id("srv/server.go"))
    if expected_saved:
        assert saved is not None and v["tier2_auto"] and is_finding_verified_fixed(go)
        assert v["sandbox"] == "inconclusive"
    else:
        assert saved is None and v["reverted"] and v["sandbox_ok"] is False
        assert not is_finding_verified_fixed(go) and "change_id" not in v


async def test_tier_2a_and_tier_1_in_same_file_stay_isolated(tmp_path: Path) -> None:
    mixed_go = (
        'package srv\n\nimport "crypto/tls"\n\nvar Config = &tls.Config{\n'
        '\tMinVersion: tls.VersionTLS10,\n'
        '\tCurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},\n}\n'
    )
    repo = tmp_path / "repo"
    (repo / "srv").mkdir(parents=True)
    (repo / "srv/go.mod").write_text("module example.com/srv\n\ngo 1.24\n")
    (repo / "srv/web.go").write_text(mixed_go)
    (repo / "quantumpatch.yaml").write_text("tier2:\n  auto_pr: true\n")
    commit(repo)
    await db.init_db()
    scan_id = await db.create_scan("https://github.com/o/r")
    await db.update_scan(scan_id, repo_local_path=str(repo))
    res = scan_repo_detailed(repo, max_candidates=100, per_algorithm_cap=100)
    findings = [c.to_finding(scan_id).model_copy(update={"id": f"{scan_id[:6]}_{c.id}"})
                for c in res.candidates if not c.likely_noise]
    await db.save_findings(scan_id, findings)
    await fix_graph.run_fix_pipeline(scan_id)

    refreshed = (await db.get_scan(scan_id)).findings
    t2a = next(f for f in refreshed if f.tier2_class == "config")
    t1 = next(f for f in refreshed if f.fix_tier.value == "tier_1_auto")
    saved = agent.load_saved_change(repo, ver(t2a)["change_id"])
    assert saved is not None
    # Saved 2a change has ONLY the hybrid curve update, never the Tier-1 MinVersion change
    saved_text = saved["files"]["srv/web.go"]
    assert "tls.X25519MLKEM768, tls.X25519, tls.CurveP256" in saved_text
    assert "tls.VersionTLS10" in saved_text
    # Workspace file never gets the Tier-2a curve edit
    disk_text = (repo / "srv/web.go").read_text()
    assert "X25519MLKEM768" not in disk_text
    assert t1.id != t2a.id


async def test_multiple_tier_2a_findings_in_one_file_patch_bottom_up(tmp_path: Path) -> None:
    two_curves = (
        'package srv\n\nimport "crypto/tls"\n\n'
        'var A = &tls.Config{\n\tMinVersion: tls.VersionTLS12,\n'
        '\tCurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},\n}\n'
        'var B = &tls.Config{\n\tMinVersion: tls.VersionTLS12,\n'
        '\tCurvePreferences: []tls.CurveID{tls.CurveP256, tls.CurveP384},\n}\n'
    )
    repo = tmp_path / "repo"
    (repo / "srv").mkdir(parents=True)
    (repo / "srv/go.mod").write_text("module example.com/srv\n\ngo 1.24\n")
    (repo / "srv/server.go").write_text(two_curves)
    (repo / "quantumpatch.yaml").write_text("tier2:\n  auto_pr: true\n")
    commit(repo)
    await db.init_db()
    scan_id = await db.create_scan("https://github.com/o/r")
    await db.update_scan(scan_id, repo_local_path=str(repo))
    res = scan_repo_detailed(repo, max_candidates=100, per_algorithm_cap=100)
    findings = [c.to_finding(scan_id).model_copy(update={"id": f"{scan_id[:6]}_{c.id}"})
                for c in res.candidates if not c.likely_noise]
    assert len([f for f in findings if f.tier2_class == "config"]) == 2
    await db.save_findings(scan_id, findings)
    await fix_graph.run_fix_pipeline(scan_id)

    t2a_findings = [f for f in (await db.get_scan(scan_id)).findings if f.tier2_class == "config"]
    change_ids = {ver(f)["change_id"] for f in t2a_findings}
    assert change_ids == {agent.tier2a_change_id("srv/server.go")}
    saved = agent.load_saved_change(repo, next(iter(change_ids)))
    assert saved is not None and len(saved["lines"]) == 2
    text = saved["files"]["srv/server.go"]
    assert "tls.X25519MLKEM768, tls.X25519, tls.CurveP256" in text
    assert "tls.X25519MLKEM768, tls.CurveP256, tls.CurveP384" in text
    assert (repo / "srv/server.go").read_text() == two_curves


async def test_tier_2c_includes_key_material_in_the_findings_api(tmp_path: Path) -> None:
    from app.db.org_findings import FindingFilters, query_org_findings

    scan_id, _ = await scan(tmp_path)
    await db.update_scan(scan_id, status="done")
    org_id = (await db.get_scan_tenant_meta(scan_id))["org_id"]
    res = await query_org_findings(org_id, FindingFilters(tier=["tier_2c"]))
    assert [i["file_path"] for i in res["items"]] == ["certs/service.pem"]
    twoa = await query_org_findings(org_id, FindingFilters(tier=["tier_2a"]))
    assert sorted(i["file_path"] for i in twoa["items"]) == ["nginx.conf", "srv/server.go"]
    assert twoa["facets"]["tier"]["tier_2a"] == 2 and twoa["facets"]["tier"]["tier_2c"] == 1
