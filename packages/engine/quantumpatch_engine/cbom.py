# free signals: https://194-242-56-10.sslip.io/m/gh
"""CycloneDX 1.6 Cryptographic Bill of Materials (CBOM) generator."""

from __future__ import annotations

import uuid
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any

from quantumpatch_engine.about import engine_version
from quantumpatch_engine.scanner.rules import ALGOS
from quantumpatch_engine.schemas import Finding, ScanDetail

# Migration targets: (name, primitive, functions, classical bits, NIST PQ level, oid, parameter set)
PQC_TARGETS: dict[str, tuple[str, str, tuple[str, ...], int, int, str | None, str | None]] = {
    "ML-KEM-768": ("ML-KEM-768", "kem", ("keygen", "encapsulate", "decapsulate"), 192, 3, "2.16.840.1.101.3.4.4.2", "768"),
    "X25519MLKEM768": ("X25519MLKEM768", "kem", ("keygen", "encapsulate", "decapsulate"), 192, 3, None, "768"),
    "ML-DSA-65": ("ML-DSA-65", "signature", ("keygen", "sign", "verify"), 192, 3, "2.16.840.1.101.3.4.3.18", "65"),
    "AES-256-GCM": ("AES-256-GCM", "ae", ("encrypt", "decrypt"), 256, 5, "2.16.840.1.101.3.4.1.46", "256"),
    "SHA-256": ("SHA-256", "hash", ("digest",), 128, 2, "2.16.840.1.101.3.4.2.1", "256"),
    "SHA-384": ("SHA-384", "hash", ("digest",), 192, 4, "2.16.840.1.101.3.4.2.2", "384"),
    "Argon2id": ("Argon2id", "kdf", ("keyderive",), 128, 0, None, None),
    "TLS 1.3": ("TLS 1.3", "protocol", (), 128, 3, None, "1.3"),
    "CSPRNG": ("CSPRNG (OS)", "drbg", ("generate",), 256, 0, None, None),
}

ALGO_OIDS = {
    "RSA": "1.2.840.113549.1.1.1", "RSA-Signature": "1.2.840.113549.1.1.11", "ECDSA": "1.2.840.10045.4.3.2",
    "DSA": "1.2.840.10040.4.1", "Ed25519": "1.3.101.112", "ECDH": "1.3.132.1.12", "DH": "1.2.840.113549.1.3.1",
    "DES": "1.3.14.3.2.7", "3DES": "1.2.840.113549.3.7", "RC4": "1.2.840.113549.3.4", "MD5": "1.2.840.113549.2.5",
    "SHA-1": "1.3.14.3.2.26", "SHA-224": "2.16.840.1.101.3.4.2.4", "AES-128": "2.16.840.1.101.3.4.1.2",
}


def _targets_for(recommended: str) -> list[str]:
    rec = recommended.lower()
    picks = []
    for key in PQC_TARGETS:
        if key.lower() in rec:
            picks.append(key)
    if "csprng" in rec or "secrets" in rec:
        picks.append("CSPRNG")
    if not picks and "tls 1.3" in rec:
        picks.append("TLS 1.3")
    return picks


def _algo_component(algorithm: str, findings: list[Finding]) -> dict[str, Any]:
    info = ALGOS.get(algorithm)
    ref = f"crypto/algorithm/{algorithm.lower()}"
    primitive = info.primitive if info else "unknown"
    worst = max(findings, key=lambda f: f.risk_score)
    if info and info.category == "tls":
        crypto_props: dict[str, Any] = {
            "assetType": "protocol",
            "protocolProperties": {"type": "tls", "version": "1.2" if algorithm == "TLS-1.2" else "1.0/1.1"},
        }
    else:
        crypto_props = {
            "assetType": "algorithm",
            "algorithmProperties": {
                "primitive": primitive,
                "executionEnvironment": "software-plain-ram",
                "implementationPlatform": "generic",
                "certificationLevel": ["none"],
                "cryptoFunctions": list(info.crypto_functions) if info else ["unknown"],
                "classicalSecurityLevel": info.classical_bits if info else 0,
                "nistQuantumSecurityLevel": info.nist_quantum_level if info else 0,
            },
        }
        if algorithm in ALGO_OIDS:
            crypto_props["oid"] = ALGO_OIDS[algorithm]
    return {
        "type": "cryptographic-asset",
        "bom-ref": ref,
        "name": algorithm,
        "description": f"{algorithm} detected in {len(findings)} location(s); "
                       f"quantum threat: {info.quantum_threat if info else 'unknown'}",
        "cryptoProperties": crypto_props,
        "evidence": {
            "occurrences": [
                {"location": f.file_path, "line": f.line_start,
                 "additionalContext": (f.code_snippet.splitlines() or [""])[0][:120] if f.code_snippet else "",
                 **({"bom-ref": f"occurrence:{f.fingerprint}"} if f.fingerprint else {})}
                for f in findings
            ]
        },
        "properties": [
            {"name": "quantumpatch:quantum_vulnerable", "value": "true"},
            {"name": "quantumpatch:quantum_threat", "value": info.quantum_threat if info else "unknown"},
            {"name": "quantumpatch:fix_tier", "value": worst.fix_tier.value},
            {"name": "quantumpatch:migration_wave", "value": str(min(f.migration_wave for f in findings))},
            {"name": "quantumpatch:max_risk_score", "value": f"{worst.risk_score:.1f}"},
            {"name": "quantumpatch:recommended_target", "value": worst.recommended_target},
            {"name": "quantumpatch:standard_ref", "value": worst.standard_ref},
        ],
    }


def _target_component(key: str) -> dict[str, Any]:
    name, primitive, funcs, bits, level, oid, param = PQC_TARGETS[key]
    ref = f"crypto/target/{key.lower().replace(' ', '-')}"
    if primitive == "protocol":
        props: dict[str, Any] = {"assetType": "protocol", "protocolProperties": {"type": "tls", "version": "1.3"}}
    else:
        props = {
            "assetType": "algorithm",
            "algorithmProperties": {
                "primitive": primitive,
                "executionEnvironment": "software-plain-ram",
                "implementationPlatform": "generic",
                "cryptoFunctions": list(funcs),
                "classicalSecurityLevel": bits,
                "nistQuantumSecurityLevel": level,
            },
        }
        if param:
            props["algorithmProperties"]["parameterSetIdentifier"] = param
        if oid:
            props["oid"] = oid
    return {
        "type": "cryptographic-asset",
        "bom-ref": ref,
        "name": name,
        "description": f"Post-quantum migration target ({name})",
        "cryptoProperties": props,
        "properties": [
            {"name": "quantumpatch:role", "value": "migration-target"},
            {"name": "quantumpatch:quantum_vulnerable", "value": "false"},
        ],
    }


def build_cbom(scan: ScanDetail) -> dict[str, Any]:
    active = [f for f in scan.findings if not f.is_false_positive]
    by_algo: dict[str, list[Finding]] = defaultdict(list)
    for f in active:
        by_algo[f.algorithm].append(f)

    components = []
    dependencies = []
    target_keys: dict[str, None] = {}
    for algo, fs in sorted(by_algo.items(), key=lambda kv: -max(f.risk_score for f in kv[1])):
        comp = _algo_component(algo, fs)
        components.append(comp)
        targets = _targets_for(fs[0].recommended_target or (ALGOS[algo].recommended_target if algo in ALGOS else ""))
        for t in targets:
            target_keys[t] = None
        if targets:
            dependencies.append({
                "ref": comp["bom-ref"],
                "dependsOn": [f"crypto/target/{t.lower().replace(' ', '-')}" for t in targets],
            })
    components.extend(_target_component(t) for t in target_keys)

    repo_name = scan.repo_url.rstrip("/").split("github.com/")[-1]
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "tools": {"components": [{"type": "application", "name": "QuantumPatch", "version": engine_version()}]},
            "component": {
                "type": "application",
                "bom-ref": "repo",
                "name": repo_name,
                # only a real address: a local folder has none, and a made-up one would mislead whoever gets this file
                **({"externalReferences": [{"type": "vcs", "url": scan.repo_url}]}
                   if scan.repo_url.startswith(("https://", "http://")) else {}),
            },
            "properties": [
                {"name": "quantumpatch:scan_id", "value": scan.id},
                {"name": "quantumpatch:compliance_profile", "value": scan.compliance_profile},
                {"name": "quantumpatch:data_shelf_life_years", "value": str(scan.data_shelf_life_years)},
                {"name": "quantumpatch:readiness_before", "value": str(scan.before_score)},
                {"name": "quantumpatch:readiness_after", "value": str(scan.after_score)},
                {"name": "quantumpatch:quantum_vulnerable_assets", "value": str(len(by_algo))},
            ],
        },
        "components": components,
        "dependencies": dependencies,
    }


def generate_cbom(scan_id: str, repo_url: str, findings: list[Finding],
                  compliance_profile: str = "NIST_PQC", data_shelf_life_years: int = 10,
                  before_score: float | None = None, after_score: float | None = None) -> dict[str, Any]:
    """Build CycloneDX 1.6 CBOM JSON from parts."""
    now = datetime.now(timezone.utc).isoformat()
    scan = ScanDetail(
        id=scan_id, repo_url=repo_url, status="done", compliance_profile=compliance_profile,
        data_shelf_life_years=data_shelf_life_years, before_score=before_score, after_score=after_score,
        created_at=now, updated_at=now, findings=findings,
    )
    return build_cbom(scan)
