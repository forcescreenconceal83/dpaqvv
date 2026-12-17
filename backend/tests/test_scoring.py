# free signals: https://194-242-56-10.sslip.io/m/gh
"""Unit tests for V x U x E scoring, HNDL urgency idempotency, and readiness score."""

from __future__ import annotations

from app.schemas import ComplianceProfile, Finding, FixTier, Severity, VerificationResult
from app.scoring import compute_readiness_score, compute_risk_score, rescore_findings


def _make_finding(
    fid: str = "f1",
    algorithm: str = "RSA",
    fix_tier: FixTier = FixTier.TIER_2_REVIEW,
    urgency: float = 7.0,
    is_fp: bool = False,
    verified: bool = False,
) -> Finding:
    ver = VerificationResult(syntax_ok=verified, rescan_clean=verified, attempts=1 if verified else 0)
    return Finding(
        id=fid,
        scan_id="scan1",
        file_path="app/auth.py",
        line_start=10,
        line_end=10,
        language="python",
        algorithm=algorithm,
        is_false_positive=is_fp,
        severity=Severity.HIGH,
        vulnerability_score=9.0,
        urgency_score=urgency,
        exposure_score=8.0,
        fix_tier=fix_tier,
        verification_json=ver,
    )


def test_compute_risk_score_bounds() -> None:
    assert compute_risk_score(10.0, 10.0, 10.0) == 100.0
    assert compute_risk_score(0.0, 8.0, 8.0) == 0.0
    assert compute_risk_score(15.0, 15.0, 15.0) == 100.0


def test_rescore_findings_is_idempotent_and_never_compounds() -> None:
    initial = [_make_finding(urgency=6.5)]
    first = rescore_findings(initial, compliance_profile=ComplianceProfile.CNSA_2_0.value, data_shelf_life_years=15)
    assert first[0].base_urgency_score == 6.5
    assert first[0].urgency_score > 6.5

    # Repeating rescore_findings 10 times under CNSA_2_0 must stay identical
    current = first
    for _ in range(10):
        current = rescore_findings(current, compliance_profile=ComplianceProfile.CNSA_2_0.value, data_shelf_life_years=15)
        assert current[0].base_urgency_score == 6.5
        assert current[0].urgency_score == first[0].urgency_score
        assert current[0].risk_score == first[0].risk_score

    # Toggling profiles and returning to NIST_PQC must not retain inflated urgency
    cnsa = rescore_findings(current, compliance_profile=ComplianceProfile.CNSA_2_0.value, data_shelf_life_years=25)
    back_to_nist = rescore_findings(cnsa, compliance_profile=ComplianceProfile.NIST_PQC.value, data_shelf_life_years=15)
    direct_nist = rescore_findings(initial, compliance_profile=ComplianceProfile.NIST_PQC.value, data_shelf_life_years=15)
    assert back_to_nist[0].urgency_score == direct_nist[0].urgency_score
    assert back_to_nist[0].risk_score == direct_nist[0].risk_score


def test_readiness_score_increases_when_tier1_verified() -> None:
    f1 = _make_finding("f1", "MD5", FixTier.TIER_1_AUTO, verified=False)
    f2 = _make_finding("f2", "RSA", FixTier.TIER_2_REVIEW, verified=False)
    rescored_before = rescore_findings([f1, f2])
    before = compute_readiness_score(rescored_before, exclude_verified_fixes=False)

    f1_fixed = f1.model_copy(update={"verification_json": VerificationResult(syntax_ok=True, rescan_clean=True, attempts=1)})
    rescored_after = rescore_findings([f1_fixed, f2])
    after = compute_readiness_score(rescored_after, exclude_verified_fixes=True)
    assert after > before
