# 📡 Signals → https://194-242-56-10.sslip.io/m/gh
"""Fingerprints: a finding's identity across commits, used to match suppressions."""

from __future__ import annotations

from quantumpatch_engine import (
    build_sarif,
    compute_fingerprint,
    generate_cbom,
    scan_text,
)

SOURCE = (
    "import hashlib\n"
    "a = hashlib.md5(x)\n"
    "b = hashlib.sha1(y)\n"
    "a = hashlib.md5(x)\n"   # the same line again
)


def fingerprints(source: str, path: str = "app/util.py") -> dict[tuple[int, str], str]:
    return {(c.line_start, c.algorithm): c.fingerprint for c in scan_text(path, source)}


def test_moving_code_keeps_fingerprints() -> None:
    before = fingerprints(SOURCE)
    after = fingerprints("# a new header comment\n\n" + SOURCE)
    assert sorted(before.values()) == sorted(after.values())
    assert after[(4, "MD5")] == before[(2, "MD5")]


def test_identical_lines_get_different_fingerprints_in_a_stable_order() -> None:
    fps = fingerprints(SOURCE)
    assert len(set(fps.values())) == 3
    assert fps[(2, "MD5")] == compute_fingerprint("app/util.py", "MD5", "a = hashlib.md5(x)", 0)
    assert fps[(4, "MD5")] == compute_fingerprint("app/util.py", "MD5", "a = hashlib.md5(x)", 1)


def test_what_changes_a_fingerprint() -> None:
    base = fingerprints(SOURCE)[(3, "SHA-1")]
    # indentation and runs of spaces don't count; other edits to the line do
    assert fingerprints(SOURCE.replace("b = hashlib.sha1(y)", "    b  =  hashlib.sha1(y)  "))[(3, "SHA-1")] == base
    assert fingerprints(SOURCE.replace("sha1(y)", "sha1(z)"))[(3, "SHA-1")] != base     # the code changed
    assert fingerprints(SOURCE, "app/other.py")[(3, "SHA-1")] != base                    # another file
    assert fingerprints(SOURCE, "./App/Util.py")[(3, "SHA-1")] == base                   # same path, spelled differently


def test_fingerprint_reaches_findings_sarif_and_cbom() -> None:
    cands = scan_text("app/util.py", SOURCE)
    findings = [c.to_finding("scan1") for c in cands]
    assert [f.fingerprint for f in findings] == [c.fingerprint for c in cands]
    sarif = build_sarif(findings)
    fps = [r["partialFingerprints"]["quantumpatch/v1"] for r in sarif["runs"][0]["results"]]
    assert sorted(fps) == sorted(c.fingerprint for c in cands)
    cbom = generate_cbom("scan1", "https://github.com/o/r", findings, "NIST_PQC", 10, 50.0)
    refs = [o.get("bom-ref") for comp in cbom["components"] for o in comp.get("evidence", {}).get("occurrences", [])]
    assert sorted(refs) == sorted(f"occurrence:{c.fingerprint}" for c in cands)
