"""PQC risk scoring (V x U x E), HNDL urgency adjustment, waves, and readiness scores.

Supports live rescoring when compliance profile (NIST_PQC / CNSA_2_0 / EU_PQC)
or data_shelf_life_years changes.
"""

from __future__ import annotations

import math
from typing import Any, Literal

from quantumpatch_engine.schemas import ComplianceProfile, Finding, FixTier, ScanMetrics, Severity

# Compliance profile deadline urgency multipliers (higher = stricter near-term deadline)
PROFILE_MULTIPLIERS: dict[str, dict[str, float]] = {
    ComplianceProfile.NIST_PQC.value: {
        "asymmetric": 1.00,
        "symmetric_tls": 1.00,
        "hash": 1.00,
        "deadline_year": 2035.0,
    },
    ComplianceProfile.CNSA_2_0.value: {
        "asymmetric": 1.25,
        "symmetric_tls": 1.15,
        "hash": 1.10,
        "deadline_year": 2030.0,
    },
    ComplianceProfile.EU_PQC.value: {
        "asymmetric": 1.15,
        "symmetric_tls": 1.10,
        "hash": 1.05,
        "deadline_year": 2032.0,
    },
}

# Baseline vulnerability scores (0-10) by algorithm family
ALGORITHM_BASE_VULNERABILITY: dict[str, float] = {
    "RSA": 9.5,
    "DH": 9.5,
    "ECDH": 9.0,
    "ECDSA": 9.0,
    "DSA": 9.5,
    "RS256": 9.0,
    "ES256": 8.8,
    "X.509": 8.5,
    "DES": 9.5,
    "3DES": 9.0,
    "RC4": 9.5,
    "AES-128": 6.5,
    "TLS-1.0": 9.0,
    "TLS-1.1": 8.8,
    "TLS-1.2": 6.8,
    "MD5": 8.5,
    "SHA-1": 8.0,
    "SHA1": 8.0,
    "SHA-224": 6.5,
}


def classify_crypto_category(algorithm: str, fix_tier: FixTier | str) -> str:
    alg = algorithm.upper()
    if any(tok in alg for tok in ("RSA", "ECDSA", "ECDH", "DSA", "DH", "RS256", "ES256", "X.509", "X509")):
        return "asymmetric"
    if any(tok in alg for tok in ("MD5", "SHA-1", "SHA1", "SHA-224", "KDF", "PRNG")):
        return "hash"
    if str(fix_tier) == FixTier.TIER_2_REVIEW.value or fix_tier == FixTier.TIER_2_REVIEW:
        return "asymmetric"
    return "symmetric_tls"


def compute_hndl_urgency(
    base_urgency: float,
    data_shelf_life_years: int,
    compliance_profile: str = ComplianceProfile.NIST_PQC.value,
    category: str = "asymmetric",
) -> float:
    """Adjust Harvest-Now-Decrypt-Later (HNDL) urgency using shelf-life and compliance profile.

    Mosca's Theorem intuition: if data_shelf_life_years + migration_time > Q-day horizon,
    urgency climbs rapidly toward 10.
    """
    profile = PROFILE_MULTIPLIERS.get(
        compliance_profile,
        PROFILE_MULTIPLIERS[ComplianceProfile.NIST_PQC.value],
    )
    multiplier = profile.get(category, 1.0)
    shelf_boost = min(3.0, max(0.0, (data_shelf_life_years - 5) * 0.18))
    adjusted = (max(1.0, min(10.0, base_urgency)) + shelf_boost) * multiplier
    return round(min(10.0, max(0.0, adjusted)), 2)


def compute_risk_score(
    vulnerability_score: float,
    urgency_score: float,
    exposure_score: float,
) -> float:
    """Compute normalized 0-100 risk score from V x U x E (each 0-10)."""
    v = max(0.0, min(10.0, vulnerability_score))
    u = max(0.0, min(10.0, urgency_score))
    e = max(0.0, min(10.0, exposure_score))
    raw = v * u * e
    return round(min(100.0, (raw / 1000.0) * 100.0), 2)


def severity_from_risk(risk_score: float, is_false_positive: bool = False) -> Severity:
    if is_false_positive:
        return Severity.INFO
    if risk_score >= 70.0:
        return Severity.CRITICAL
    if risk_score >= 45.0:
        return Severity.HIGH
    if risk_score >= 22.0:
        return Severity.MEDIUM
    return Severity.LOW


def assign_migration_wave(finding: Finding) -> Literal[1, 2, 3]:
    """Wave 1: quick Tier-1 auto-fixes; Wave 2: high-risk Tier-2; Wave 3: remaining."""
    if finding.fix_tier == FixTier.TIER_1_AUTO:
        return 1
    if finding.risk_score >= 50.0 or finding.severity in (Severity.CRITICAL, Severity.HIGH):
        return 2
    return 3


def is_finding_verified_fixed(finding: Finding) -> bool:
    """True when a Tier-1 finding passed syntax_ok and rescan_clean verification, the sandbox didn't find a
    regression (sandbox_ok False) and the patch wasn't reverted."""
    ver = finding.verification_json
    if hasattr(ver, "model_dump"):
        ver = ver.model_dump()
    if not isinstance(ver, dict):
        return False
    return bool(ver.get("syntax_ok") and ver.get("rescan_clean") and not ver.get("reverted")
                and ver.get("sandbox_ok") is not False)


def rescore_findings(
    findings: list[Finding],
    compliance_profile: str = ComplianceProfile.NIST_PQC.value,
    data_shelf_life_years: int = 10,
) -> list[Finding]:
    """Recalculate HNDL urgency, V x U x E risk score, severity, and migration wave."""
    updated: list[Finding] = []
    for f in findings:
        if f.is_false_positive:
            fp_base = f.base_urgency_score if f.base_urgency_score is not None else f.urgency_score
            updated.append(
                f.model_copy(
                    update={
                        "base_urgency_score": fp_base,
                        "risk_score": 0.0,
                        "severity": Severity.INFO,
                        "migration_wave": 3,
                    }
                )
            )
            continue

        category = classify_crypto_category(f.algorithm, f.fix_tier)
        raw_base = f.base_urgency_score if f.base_urgency_score is not None else (f.urgency_score or 6.0)
        adj_urgency = compute_hndl_urgency(
            base_urgency=raw_base,
            data_shelf_life_years=data_shelf_life_years,
            compliance_profile=compliance_profile,
            category=category,
        )
        vuln = f.vulnerability_score
        if vuln <= 0.0:
            for key, default_v in ALGORITHM_BASE_VULNERABILITY.items():
                if key in f.algorithm.upper():
                    vuln = default_v
                    break
            else:
                vuln = 7.0
        exp = f.exposure_score if f.exposure_score > 0.0 else 6.0
        risk = compute_risk_score(vuln, adj_urgency, exp)
        sev = severity_from_risk(risk, is_false_positive=False)
        candidate = f.model_copy(
            update={
                "vulnerability_score": round(vuln, 2),
                "base_urgency_score": round(raw_base, 2),
                "urgency_score": adj_urgency,
                "exposure_score": round(exp, 2),
                "risk_score": risk,
                "severity": sev,
            }
        )
        wave = assign_migration_wave(candidate)
        updated.append(candidate.model_copy(update={"migration_wave": wave}))

    # Sort confirmed high-risk findings first, false positives last
    updated.sort(key=lambda item: (item.is_false_positive, item.migration_wave, -item.risk_score))
    return updated


def compute_readiness_score(findings: list[Finding], exclude_verified_fixes: bool = True) -> float:
    """Calculate 0-100 Quantum Readiness Score from remaining active vulnerabilities."""
    active = [
        f
        for f in findings
        if not f.is_false_positive and not (exclude_verified_fixes and is_finding_verified_fixed(f))
    ]
    if not active:
        return 100.0

    total_weighted_risk = sum(
        f.risk_score * (1.1 if f.fix_tier == FixTier.TIER_2_REVIEW else 1.0)
        for f in active
    )
    score = 100.0 * math.exp(-total_weighted_risk / 300.0)
    return round(max(5.0, min(99.0, score)), 1)


def compute_scan_metrics(
    findings: list[Finding],
    total_candidates: int,
    total_cost_usd: float,
    latency_ms: int,
) -> ScanMetrics:
    false_positives = sum(1 for f in findings if f.is_false_positive)
    confirmed = sum(1 for f in findings if not f.is_false_positive)
    denom = max(total_candidates, len(findings), 1)
    fp_pct = round((false_positives / denom) * 100.0, 1)
    return ScanMetrics(
        total_candidates=denom,
        confirmed_findings=confirmed,
        false_positives=false_positives,
        fp_reduction_pct=fp_pct,
        total_cost_usd=round(total_cost_usd, 6),
        latency_ms=max(0, int(latency_ms)),
    )


def summarize_waves(findings: list[Finding]) -> dict[str, Any]:
    active = [f for f in findings if not f.is_false_positive]
    return {
        "wave_1": [f.id for f in active if f.migration_wave == 1],
        "wave_2": [f.id for f in active if f.migration_wave == 2],
        "wave_3": [f.id for f in active if f.migration_wave == 3],
    }
