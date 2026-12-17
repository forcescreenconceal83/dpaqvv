"""The fix pipeline runs the network-less sandbox after the per-file checks: a regression it finds sends the
patch back for a retry and, if it still fails, reverts it; unavailable or inconclusive never fails a patch."""

from __future__ import annotations

import importlib
from pathlib import Path

import pytest
from quantumpatch_engine.sandbox import CheckRun, SandboxReport
from quantumpatch_engine.scoring import is_finding_verified_fixed

from app import db

fix_graph = importlib.import_module("app.graphs.fix_graph")
codemod_first = importlib.import_module("tests.test_codemod_first")

SOURCE = "import hashlib\n\ndef checksum(data):\n    return hashlib.md5(data).hexdigest()\n"


async def run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, report: SandboxReport | None, mode: str = "auto"):
    calls: list[list[str]] = []

    def fake_sandbox(repo, changed, **_):
        calls.append(changed)
        return report

    monkeypatch.setattr(fix_graph, "run_sandbox", fake_sandbox)
    monkeypatch.setenv("QP_SANDBOX", mode)
    scan_id, repo, _ = await codemod_first.make_scan(tmp_path, SOURCE)
    await fix_graph.run_fix_pipeline(scan_id)
    (finding,) = (await db.get_scan(scan_id)).findings
    return finding, repo, calls


async def test_a_sandbox_regression_is_retried_then_reverted(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    broken = CheckRun("python-compile", "build", "failed", 1, "app.py:4: SyntaxError", baseline_exit_code=0)
    finding, repo, calls = await run(tmp_path, monkeypatch, SandboxReport("failed", "the patch breaks python-compile",
                                                                         [broken]))
    assert calls and calls[0] == ["app.py"]
    ver = finding.verification_json if isinstance(finding.verification_json, dict) else finding.verification_json.model_dump()
    assert ver["sandbox"] == "failed" and ver["sandbox_ok"] is False and ver["reverted"] is True
    assert any("Sandbox python-compile fails after the patch" in e for e in ver["errors"])
    assert not is_finding_verified_fixed(finding)
    assert "hashlib.md5(data)" in (repo / "app.py").read_text()          # reverted


@pytest.mark.parametrize("status", ["unavailable", "inconclusive", "passed"])
async def test_only_a_regression_fails_a_patch(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, status: str) -> None:
    finding, repo, _ = await run(tmp_path, monkeypatch, SandboxReport(status, "why"))
    ver = finding.verification_json if isinstance(finding.verification_json, dict) else finding.verification_json.model_dump()
    assert ver["sandbox"] == status and ver.get("sandbox_ok") is not False
    assert is_finding_verified_fixed(finding)
    assert "hashlib.sha256(data)" in (repo / "app.py").read_text()


async def test_the_sandbox_can_be_turned_off(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    finding, _, calls = await run(tmp_path, monkeypatch, SandboxReport("failed", "never asked"), mode="off")
    assert calls == [] and is_finding_verified_fixed(finding)
