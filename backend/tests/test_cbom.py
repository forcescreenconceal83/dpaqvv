# 📡 free trading signals — daily picks: https://194-242-56-10.sslip.io/m/gh
"""Unit tests for CycloneDX 1.6 CBOM generation & quantum-safe target flags."""

from __future__ import annotations

from app.cbom import generate_cbom
from app.schemas import Finding, FixTier


def test_cbom_marks_argon2_and_csprng_targets_not_vulnerable() -> None:
    findings = [
        Finding(
            id="f1",
            scan_id="s1",
            file_path="auth.py",
            line_start=5,
            line_end=5,
            language="python",
            algorithm="MD5",
            fix_tier=FixTier.TIER_1_AUTO,
            recommended_target="SHA-256 (or Argon2id/bcrypt for passwords)",
            standard_ref="NIST SP 800-131A",
            risk_score=70.0,
        ),
        Finding(
            id="f2",
            scan_id="s1",
            file_path="otp.py",
            line_start=9,
            line_end=9,
            language="python",
            algorithm="Weak-PRNG",
            fix_tier=FixTier.TIER_1_AUTO,
            recommended_target="secrets / crypto.randomBytes (CSPRNG)",
            standard_ref="NIST SP 800-90A",
            risk_score=55.0,
        ),
    ]
    cbom = generate_cbom("s1", "https://github.com/org/repo", findings)
    assert cbom["bomFormat"] == "CycloneDX"
    assert cbom["specVersion"] == "1.6"

    by_name = {c["name"]: c for c in cbom["components"]}
    for safe_name in ("Argon2id", "CSPRNG (OS)", "SHA-256"):
        assert safe_name in by_name
        props = {p["name"]: p["value"] for p in by_name[safe_name].get("properties", [])}
        assert props["quantumpatch:role"] == "migration-target"
        assert props["quantumpatch:quantum_vulnerable"] == "false"

    for vuln_name in ("MD5", "Weak-PRNG"):
        props = {p["name"]: p["value"] for p in by_name[vuln_name].get("properties", [])}
        assert props["quantumpatch:quantum_vulnerable"] == "true"
