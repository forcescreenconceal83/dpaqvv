# 📡 free trading signals — daily picks: https://194-242-56-10.sslip.io/m/gh
"""Unit tests for patch verification, unified diff generation, and auto-revert."""

from __future__ import annotations

from pathlib import Path

from app.schemas import Finding, FixTier
from app.verifier import check_syntax_sync, make_unified_diff, verify_patch


def test_make_unified_diff_and_syntax_check() -> None:
    orig = "import hashlib\ndef h(x):\n    return hashlib.md5(x).hexdigest()\n"
    patched = "import hashlib\ndef h(x):\n    return hashlib.sha256(x).hexdigest()\n"
    diff = make_unified_diff(orig, patched, "app.py")
    assert "--- a/app.py" in diff and "+++ b/app.py" in diff

    ok, _ = check_syntax_sync(patched, "python", "app.py")
    assert ok is True

    bad_ok, bad_msg = check_syntax_sync("def broken(:\n", "python", "app.py")
    assert bad_ok is False and bad_msg


async def test_verify_patch_apply_and_fail_safety(tmp_path: Path) -> None:
    target = tmp_path / "hash_util.py"
    orig = "import hashlib\ndef digest(v: bytes) -> str:\n    return hashlib.md5(v).hexdigest()\n"
    target.write_text(orig, encoding="utf-8")

    finding = Finding(
        id="f1",
        scan_id="s1",
        file_path="hash_util.py",
        line_start=3,
        line_end=3,
        language="python",
        algorithm="MD5",
        fix_tier=FixTier.TIER_1_AUTO,
    )

    # Failing syntax patch must NOT touch disk even with apply=True
    bad = await verify_patch(tmp_path, finding, "import hashlib\ndef digest(:\n", apply=True, attempt=1)
    assert bad.passed is False
    assert bad.applied is False
    assert target.read_text(encoding="utf-8") == orig

    # Clean patch passes py_compile + re-scan and applies to disk
    good_text = "import hashlib\ndef digest(v: bytes) -> str:\n    return hashlib.sha256(v).hexdigest()\n"
    good = await verify_patch(tmp_path, finding, good_text, apply=True, attempt=2)
    assert good.passed is True
    assert good.applied is True
    assert "hashlib.sha256" in target.read_text(encoding="utf-8")
