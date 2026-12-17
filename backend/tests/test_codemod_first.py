# 📡 Signals → https://194-242-56-10.sslip.io/m/gh
"""Tier-1 auto-fix is codemod-first: deterministic rewrite, AI only when no codemod applies, and each
finding is verified on its own."""

from __future__ import annotations

import importlib
import subprocess
from pathlib import Path

import pytest
from quantumpatch_engine import scan_text

from app import db

fix_graph = importlib.import_module("app.graphs.fix_graph")

SOURCE = (
    "import hashlib\n"
    "\n"
    "def checksum(data):\n"
    "    return hashlib.md5(data).hexdigest()\n"
    "\n"
    "\n"
    "\n"
    "\n"
    "def store(user, password):\n"
    "    user.pw = hashlib.md5(password.encode()).hexdigest()\n"
)


def make_repo(tmp_path: Path, source: str, extra: dict[str, str] | None) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text(source)
    for name, text in (extra or {}).items():
        (repo / name).write_text(text)
    for cmd in (["init", "-q"], ["add", "."], ["-c", "user.email=t@example.com", "-c", "user.name=t", "commit", "-qm", "x"]):
        subprocess.run(["git", *cmd], cwd=repo, check=True)
    return repo


async def make_scan(tmp_path: Path, source: str = SOURCE, extra: dict[str, str] | None = None) -> tuple[str, Path, list]:
    repo = make_repo(tmp_path, source, extra)
    await db.init_db()
    scan_id = await db.create_scan("https://github.com/o/r")
    await db.update_scan(scan_id, repo_local_path=str(repo))
    findings = [c.to_finding(scan_id).model_copy(update={"id": f"{scan_id[:6]}_{c.id}"})
                for c in scan_text("app.py", source) if not c.likely_noise]
    await db.save_findings(scan_id, findings)
    return scan_id, repo, findings


def by_line(findings) -> dict[int, dict]:
    """line -> the finding's verification_json as a dict, plus its patch."""
    out = {}
    for f in findings:
        v = f.verification_json if isinstance(f.verification_json, dict) else f.verification_json.model_dump()
        out[f.line_start] = {**v, "patch_diff": f.patch_diff}
    return out


async def test_codemod_fixes_what_is_safe_and_skips_the_rest_without_an_llm(tmp_path: Path) -> None:
    scan_id, repo, _ = await make_scan(tmp_path)
    await fix_graph.run_fix_pipeline(scan_id)
    after = by_line((await db.get_scan(scan_id)).findings)

    checksum, password = after[4], after[10]
    assert checksum["syntax_ok"] and checksum["rescan_clean"]
    assert checksum["method"].startswith("codemod")
    assert "+    return hashlib.sha256(data).hexdigest()" in checksum["patch_diff"]

    # Same file, same algorithm: the password one must not count as fixed just because the file
    # has fewer MD5 hits now. It is Tier 2c (stored hashes), so the reason says why and points to the plan.
    assert password["skipped"] is True
    assert "password" in password["skip_reason"] and "Tier-2c" in password["skip_reason"]
    assert not password["syntax_ok"]
    text = (repo / "app.py").read_text()
    assert "return hashlib.sha256(data)" in text and "hashlib.md5(password.encode())" in text


TLS_SOURCE = (
    "import hashlib\n"
    "import ssl\n"
    "\n"
    "def checksum(data):\n"
    "    return hashlib.md5(data).hexdigest()\n"
    "\n"
    "\n"
    "\n"
    "\n"
    "ctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1)\n"
)


def platform_ai(monkeypatch: pytest.MonkeyPatch) -> None:
    """The server's own AI key (the "platform" key): what an organization without its own provider uses."""
    monkeypatch.setenv("LLM_API_KEYS", "test-key")
    monkeypatch.setenv("LLM_STRONG_MODEL", "fake-strong")
    monkeypatch.setenv("LLM_FAST_MODEL", "fake-fast")


async def test_ai_is_only_asked_when_no_codemod_applies(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # ssl.PROTOCOL_TLSv1: the codemod can't tell a client from a server, so the AI is asked.
    scan_id, repo, _ = await make_scan(tmp_path, TLS_SOURCE)
    asked: list[int] = []

    async def fake_ai(*, finding, original_content, **_):
        asked.append(finding.line_start)
        return original_content.replace("ssl.PROTOCOL_TLSv1", "ssl.PROTOCOL_TLS_CLIENT")

    platform_ai(monkeypatch)
    monkeypatch.setattr(fix_graph, "_generate_remediated_content", fake_ai)
    await fix_graph.run_fix_pipeline(scan_id)
    after = by_line((await db.get_scan(scan_id)).findings)

    assert asked == [10]
    assert after[5]["method"].startswith("codemod")
    assert after[10]["method"] == "AI patch (fake-strong)"
    assert after[10]["syntax_ok"] and after[10]["rescan_clean"]
    assert "ssl.PROTOCOL_TLS_CLIENT" in (repo / "app.py").read_text()


async def test_a_tier_2c_finding_gets_a_review_diff_but_is_never_applied(tmp_path: Path,
                                                                         monkeypatch: pytest.MonkeyPatch) -> None:
    # Stored password hashes: swapping MD5 would lock every user out, so the AI drafts a migration for review.
    scan_id, repo, findings = await make_scan(tmp_path)
    password = next(f for f in findings if f.line_start == 10)
    assert (password.fix_tier.value, password.data_impact) == ("tier_2_review", "stored")

    async def fake_ai(*, finding, original_content, **_):
        return original_content.replace("hashlib.md5(password.encode())", "argon2_hash(password)")

    platform_ai(monkeypatch)
    monkeypatch.setattr(fix_graph, "_generate_remediated_content", fake_ai)
    await fix_graph.run_fix_pipeline(scan_id)
    after = by_line((await db.get_scan(scan_id)).findings)

    assert "+    user.pw = argon2_hash(password)" in after[10]["patch_diff"]   # a review diff...
    assert "hashlib.md5(password.encode())" in (repo / "app.py").read_text()  # ...never applied
    assert after[4]["method"].startswith("codemod")                           # the checksum still is


async def test_a_patch_that_leaves_the_finding_in_place_is_not_verified(tmp_path: Path,
                                                                         monkeypatch: pytest.MonkeyPatch) -> None:
    # Two MD5 uses on separate lines; the "AI" removes the other one, not the finding it was asked about.
    source = "import hashlib\na = hashlib.md5(x)  # etag\nb = hashlib.md5(y)\n"
    scan_id, _repo, _ = await make_scan(tmp_path, source)

    async def wrong_ai(*, finding, original_content, **_):
        return original_content.replace("b = hashlib.md5(y)", "b = hashlib.sha256(y)")

    platform_ai(monkeypatch)
    monkeypatch.setattr(fix_graph, "_generate_remediated_content", wrong_ai)
    await fix_graph.run_fix_pipeline(scan_id)
    after = by_line((await db.get_scan(scan_id)).findings)
    assert not after[2]["rescan_clean"] and after[2]["reverted"]
    assert any("still finds this MD5 finding" in e for e in after[2]["errors"])


async def test_a_hash_helper_used_for_passwords_elsewhere_is_not_rewritten(tmp_path: Path) -> None:
    source = "import hashlib\n\ndef digest(value):\n    return hashlib.md5(value).hexdigest()\n"
    scan_id, repo, _ = await make_scan(tmp_path, source, {"accounts.py": "from app import digest\nrow.pw = digest(password)\n"})
    await fix_graph.run_fix_pipeline(scan_id)
    after = by_line((await db.get_scan(scan_id)).findings)
    assert after[4]["skipped"] and "called with a password at accounts.py:2" in after[4]["skip_reason"]
    assert (repo / "app.py").read_text() == source
