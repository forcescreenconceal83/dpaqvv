# 📡 Signals → https://194-242-56-10.sslip.io/m/gh
"""Verify quantumpatch_engine decoupling (zero FastAPI/aiosqlite/uvicorn/app), SARIF 2.1.0, and URL guard."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from quantumpatch_engine import (
    audit_repo_dependencies,
    build_cbom,
    build_executive_report,
    build_sarif,
    compute_readiness_score,
    rescore_findings,
    scan_repo_detailed,
    validate_github_repo_url,
    verify_patch,
)
from quantumpatch_engine.schemas import Finding, FixTier, ScanDetail, ScanStatus, Severity


def test_engine_imports_and_runs_without_web_or_db_dependencies(tmp_path: Path) -> None:
    """In a clean Python process, using the core engine must never import fastapi, aiosqlite, uvicorn, or app."""
    repo = tmp_path / "sample_repo"
    repo.mkdir()
    (repo / "crypto_utils.py").write_text(
        "import hashlib\n\ndef digest(data: bytes) -> str:\n    return hashlib.md5(data).hexdigest()\n",
        encoding="utf-8",
    )
    (repo / "requirements.txt").write_text("cryptography==42.0.0\npyjwt==2.8.0\n", encoding="utf-8")

    engine_pkg_root = str(Path(__file__).resolve().parents[1])
    script = f"""
import json, sys
sys.path.insert(0, {engine_pkg_root!r})
import quantumpatch_engine as qp
from quantumpatch_engine.schemas import ScanDetail, ScanStatus

res = qp.scan_repo_detailed({str(repo)!r}, max_candidates=10)
assert res.total_candidates >= 1
findings = [c.to_finding("eng_test") for c in res.candidates]
rescored = qp.rescore_findings(findings, compliance_profile="NIST_PQC", data_shelf_life_years=10)
score = qp.compute_readiness_score(rescored, exclude_verified_fixes=False)
cbom = qp.generate_cbom("eng_test", "https://github.com/org/sample", rescored)
sarif = qp.build_sarif(rescored, repo_url="https://github.com/org/sample")
deps = qp.audit_repo_dependencies("eng_test", {str(repo)!r})
scan = ScanDetail(
    id="eng_test",
    repo_url="https://github.com/org/sample",
    status=ScanStatus.DONE,
    compliance_profile="NIST_PQC",
    data_shelf_life_years=10,
    before_score=score,
    created_at="2026-12-11T00:00:00Z",
    updated_at="2026-12-11T00:00:00Z",
    findings=rescored,
)
rep = qp.build_executive_report(scan, dep_audit=deps)

forbidden = [m for m in sys.modules if m.startswith(("fastapi", "aiosqlite", "uvicorn", "app"))]
print(json.dumps({{"forbidden": forbidden, "sarif_version": sarif["version"], "deps": deps["total_crypto_deps"]}}))
"""
    proc = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, check=True)
    data = json.loads(proc.stdout.strip())
    assert data["forbidden"] == []
    assert data["sarif_version"] == "2.1.0"
    assert data["deps"] == 2


async def test_build_sarif_outputs_valid_schema_and_filters_fp(tmp_path: Path) -> None:
    findings = [
        Finding(
            id="f1",
            scan_id="s1",
            file_path="src\\auth.py",
            line_start=12,
            line_end=12,
            language="python",
            algorithm="MD5",
            standard_ref="RFC 6151",
            is_false_positive=False,
            severity=Severity.HIGH,
            migration_wave=1,
            vulnerability_score=9.0,
            base_urgency_score=7.0,
            urgency_score=7.9,
            exposure_score=8.0,
            risk_score=56.8,
            ai_reasoning="MD5 used for token signature at src/auth.py:12.",
            fix_tier=FixTier.TIER_1_AUTO,
            recommended_target="SHA-256",
        ),
        Finding(
            id="f2",
            scan_id="s1",
            file_path="src/other.py",
            line_start=30,
            line_end=32,
            language="python",
            algorithm="MD5",
            standard_ref="RFC 6151",
            is_false_positive=False,
            severity=Severity.MEDIUM,
            migration_wave=1,
            vulnerability_score=9.0,
            base_urgency_score=5.0,
            urgency_score=5.0,
            exposure_score=5.0,
            risk_score=22.5,
            ai_reasoning="MD5 checksum at src/other.py:30.",
            fix_tier=FixTier.TIER_1_AUTO,
            recommended_target="SHA-256",
        ),
        Finding(
            id="f_fp",
            scan_id="s1",
            file_path="tests/test_hash.py",
            line_start=5,
            line_end=5,
            language="python",
            algorithm="RSA",
            is_false_positive=True,
            severity=Severity.INFO,
            migration_wave=3,
            fix_tier=FixTier.TIER_2_REVIEW,
        ),
    ]

    sarif = build_sarif(findings, repo_url="https://github.com/acme/demo")
    assert sarif["$schema"] == "https://json.schemastore.org/sarif-2.1.0.json"
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"]) == 1

    run = sarif["runs"][0]
    rules = run["tool"]["driver"]["rules"]
    results = run["results"]
    # Two confirmed MD5 findings share one deduplicated QP-MD5 rule; FP excluded by default
    assert len(rules) == 1
    assert rules[0]["id"] == "QP-MD5"
    assert len(results) == 2
    assert results[0]["level"] == "error"
    assert results[1]["level"] == "warning"
    assert results[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "src/auth.py"
    assert results[0]["locations"][0]["physicalLocation"]["region"] == {"startLine": 12, "endLine": 12}

    sarif_with_fp = build_sarif(findings, include_false_positives=True)
    assert len(sarif_with_fp["runs"][0]["results"]) == 3

    # Quick sanity check on verify_patch + build_cbom from top-level exports
    repo = tmp_path / "verify_repo"
    repo.mkdir()
    f = repo / "app.py"
    f.write_text("import hashlib\nx = hashlib.md5(b'a').hexdigest()\n", encoding="utf-8")
    target = Finding(
        id="vf1",
        scan_id="s1",
        file_path="app.py",
        line_start=2,
        line_end=2,
        language="python",
        algorithm="MD5",
        fix_tier=FixTier.TIER_1_AUTO,
        recommended_target="SHA-256",
    )
    outcome = await verify_patch(repo, target, "import hashlib\nx = hashlib.sha256(b'a').hexdigest()\n", apply=False)
    assert outcome.passed
    scan_res = scan_repo_detailed(repo)
    assert scan_res.total_candidates >= 1
    cbom = build_cbom(
        ScanDetail(
            id="s1",
            repo_url="https://github.com/acme/demo",
            status=ScanStatus.DONE,
            compliance_profile="NIST_PQC",
            data_shelf_life_years=10,
            created_at="2026-12-11T00:00:00Z",
            updated_at="2026-12-11T00:00:00Z",
            findings=[target],
        )
    )
    assert cbom["specVersion"] == "1.6"


def test_validate_github_repo_url() -> None:
    assert validate_github_repo_url("https://github.com/OWASP/PyGoat.git/") == "https://github.com/OWASP/PyGoat"
    for bad in ("/etc/passwd", "C:\\repo", "file:///tmp/repo", "http://github.com/a/b", "https://gitlab.com/a/b"):
        with pytest.raises(ValueError):
            validate_github_repo_url(bad)
