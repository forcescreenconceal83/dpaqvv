# 📡 Trading signals: https://194-242-56-10.sslip.io/m/gh
"""Unit tests for deterministic AST + regex crypto scanner & noise classification."""

from __future__ import annotations

from pathlib import Path

from app.scanner.engine import scan_repo_detailed


def test_scanner_detects_weak_crypto_and_ignores_sha256_and_git_shas(tmp_path: Path) -> None:
    (tmp_path / "auth.py").write_text(
        "import hashlib\n"
        "def bad(v):\n"
        "    return hashlib.md5(v).hexdigest()\n"
        "def safe(v):\n"
        "    return hashlib.sha256(v).hexdigest()\n"
        "COMMIT_SHA = '4ea79b003fb4301189f387a58fb827092e1a7ec7'\n",
        encoding="utf-8",
    )
    (tmp_path / "key_tester.py").write_text(
        "from cryptography.hazmat.primitives.asymmetric import rsa\n"
        "def make_key():\n"
        "    return rsa.generate_private_key(public_exponent=65537, key_size=2048)\n",
        encoding="utf-8",
    )
    tests_dir = tmp_path / "tests"
    tests_dir.mkdir()
    (tests_dir / "test_auth.py").write_text(
        "import hashlib\n"
        "def test_legacy():\n"
        "    return hashlib.sha1(b'x').hexdigest()\n",
        encoding="utf-8",
    )

    result = scan_repo_detailed(tmp_path, max_candidates=15)
    algos = {(c.file_path, c.algorithm): c for c in result.candidates}

    assert ("auth.py", "MD5") in algos
    assert ("key_tester.py", "RSA") in algos
    assert algos[("key_tester.py", "RSA")].in_test_file is False

    assert ("tests/test_auth.py", "SHA-1") in algos
    assert algos[("tests/test_auth.py", "SHA-1")].in_test_file is True

    # SHA-256 and commit SHAs must never be flagged
    assert all(c.algorithm not in ("SHA-256", "SHA256") for c in result.candidates)
