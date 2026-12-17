# 📡 Trading signals: https://194-242-56-10.sslip.io/m/gh
"""Cryptographic dependency & lockfile PQC readiness auditor.

Inspects manifests & lockfiles inside the path-jailed repository clone (Python, Node, Go, Rust,
Swift, .NET, Maven, Gradle) and classifies crypto/TLS libraries against PQC readiness
(pqc_ready, hybrid_capable, classical_only, deprecated_unsafe).
"""

from __future__ import annotations

import json
import os
import re
import tomllib
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

from quantumpatch_engine.tools import SKIP_DIRS

# Curated PQC library catalog (lowercase canonical package name -> metadata)
CRYPTO_DEP_CATALOG: dict[str, dict[str, str]] = {
    # PQC-native / memory-hard KDFs
    "liboqs": {
        "pqc_status": "pqc_ready",
        "risk_level": "low",
        "quantum_note": "Open Quantum Safe library providing NIST FIPS 203/204/205 (ML-KEM, ML-DSA, SLH-DSA).",
        "recommended_upgrade": "Keep updated to >=0.10.0 for finalized FIPS 203/204/205 parameter sets.",
    },
    "oqs": {
        "pqc_status": "pqc_ready",
        "risk_level": "low",
        "quantum_note": "Bindings for liboqs PQC primitives (NIST FIPS 203/204/205).",
        "recommended_upgrade": "Keep aligned with finalized NIST ML-KEM-768 / ML-DSA-65.",
    },
    "pqcrypto": {
        "pqc_status": "pqc_ready",
        "risk_level": "low",
        "quantum_note": "Post-quantum cryptography primitives package.",
        "recommended_upgrade": "Verify alignment with NIST FIPS 203/204 OIDs.",
    },
    "pqcrypto-mlkem": {
        "pqc_status": "pqc_ready",
        "risk_level": "low",
        "quantum_note": "Rust NIST FIPS 203 ML-KEM post-quantum key encapsulation crate.",
        "recommended_upgrade": "Keep aligned with finalized FIPS 203 parameter sets.",
    },
    "pqcrypto-mldsa": {
        "pqc_status": "pqc_ready",
        "risk_level": "low",
        "quantum_note": "Rust NIST FIPS 204 ML-DSA post-quantum digital signature crate.",
        "recommended_upgrade": "Keep aligned with finalized FIPS 204 parameter sets.",
    },
    "ml-kem": {
        "pqc_status": "pqc_ready",
        "risk_level": "low",
        "quantum_note": "RustCrypto FIPS 203 ML-KEM implementation.",
        "recommended_upgrade": "Use ML-KEM-768 or hybrid X25519MLKEM768.",
    },
    "ml-dsa": {
        "pqc_status": "pqc_ready",
        "risk_level": "low",
        "quantum_note": "RustCrypto FIPS 204 ML-DSA signature implementation.",
        "recommended_upgrade": "Use ML-DSA-65 or ML-DSA-87 for long-lived signatures.",
    },
    "bcrypt": {
        "pqc_status": "pqc_ready",
        "risk_level": "low",
        "quantum_note": "Password hashing KDF (symmetric/memory-hard); quantum-safe against Shor.",
        "recommended_upgrade": "Maintain work factor >=12 or consider Argon2id for new systems.",
    },
    "bcryptjs": {
        "pqc_status": "pqc_ready",
        "risk_level": "low",
        "quantum_note": "Password hashing KDF; unaffected by Shor's algorithm.",
        "recommended_upgrade": "Maintain strong salt rounds (>=12).",
    },
    "argon2-cffi": {
        "pqc_status": "pqc_ready",
        "risk_level": "low",
        "quantum_note": "OWASP-recommended memory-hard password KDF (Argon2id); quantum-resistant.",
        "recommended_upgrade": "No PQC replacement required.",
    },
    "argon2": {
        "pqc_status": "pqc_ready",
        "risk_level": "low",
        "quantum_note": "Memory-hard password KDF (Argon2id); quantum-resistant.",
        "recommended_upgrade": "No PQC replacement required.",
    },
    # Hybrid-capable libraries
    "cryptography": {
        "pqc_status": "hybrid_capable",
        "risk_level": "medium",
        "quantum_note": "Modern Python crypto library; classical RSA/ECDSA calls remain Shor-vulnerable, TLS/OpenSSL 3.5+ supports X25519MLKEM768.",
        "recommended_upgrade": "Upgrade to >=43.0 + OpenSSL 3.5+ for hybrid X25519MLKEM768 and eliminate MD5/SHA-1/RSA-2048.",
    },
    "bouncycastle": {
        "pqc_status": "hybrid_capable",
        "risk_level": "medium",
        "quantum_note": "BouncyCastle >=1.78 includes ML-KEM/ML-DSA; older versions only offer classical RSA/ECDSA.",
        "recommended_upgrade": "Upgrade to BouncyCastle >=1.79 and migrate key exchange/signatures to ML-KEM / ML-DSA.",
    },
    "bouncycastle.cryptography": {
        "pqc_status": "hybrid_capable",
        "risk_level": "medium",
        "quantum_note": ".NET BouncyCastle Cryptography library; >=2.4 supports NIST ML-KEM/ML-DSA alongside classical APIs.",
        "recommended_upgrade": "Keep >=2.5 and migrate RSA/ECDSA/ECDH call sites to ML-KEM / ML-DSA.",
    },
    "bouncycastlenet": {
        "pqc_status": "hybrid_capable",
        "risk_level": "medium",
        "quantum_note": "Legacy .NET BouncyCastle package; classical-only in older 1.x releases.",
        "recommended_upgrade": "Migrate to BouncyCastle.Cryptography >=2.5 for NIST ML-KEM/ML-DSA support.",
    },
    "bcprov": {
        "pqc_status": "hybrid_capable",
        "risk_level": "medium",
        "quantum_note": "BouncyCastle JCE provider; >=1.78 supports NIST FIPS 203/204.",
        "recommended_upgrade": "Upgrade bcprov-jdk18on >=1.79 and enable ML-KEM/ML-DSA.",
    },
    "golang.org/x/crypto": {
        "pqc_status": "hybrid_capable",
        "risk_level": "medium",
        "quantum_note": "Go extended crypto; Go 1.24+ stdlib crypto/mlkem + crypto/tls supports X25519MLKEM768.",
        "recommended_upgrade": "Use Go 1.24+ stdlib crypto/mlkem and Argon2id/SHA-256.",
    },
    "passlib": {
        "pqc_status": "hybrid_capable",
        "risk_level": "medium",
        "quantum_note": "Supports Argon2/bcrypt (safe) alongside legacy MD5/SHA1 crypt schemes.",
        "recommended_upgrade": "Ensure default scheme is argon2 or bcrypt_sha256, never md5_crypt/sha1_crypt.",
    },
    "rustls": {
        "pqc_status": "hybrid_capable",
        "risk_level": "medium",
        "quantum_note": "Rust TLS library; >=0.23 with aws-lc-rs supports hybrid X25519MLKEM768.",
        "recommended_upgrade": "Use rustls >=0.23 with aws-lc-rs provider and TLS 1.3 + X25519MLKEM768.",
    },
    "aws-lc-rs": {
        "pqc_status": "hybrid_capable",
        "risk_level": "medium",
        "quantum_note": "Rust bindings to AWS-LC; supports NIST ML-KEM and hybrid TLS key exchange.",
        "recommended_upgrade": "Keep updated and prefer hybrid X25519MLKEM768 + AES-256-GCM.",
    },
    "ring": {
        "pqc_status": "hybrid_capable",
        "risk_level": "medium",
        "quantum_note": "Rust BoringSSL-derived crypto library; classical RSA/ECDSA/Ed25519 remain Shor-vulnerable.",
        "recommended_upgrade": "Pair with aws-lc-rs / ml-kem / ml-dsa for post-quantum key exchange and signatures.",
    },
    "openssl": {
        "pqc_status": "hybrid_capable",
        "risk_level": "medium",
        "quantum_note": "OpenSSL bindings; OpenSSL 3.5+ adds native ML-KEM/ML-DSA/SLH-DSA and X25519MLKEM768.",
        "recommended_upgrade": "Link against OpenSSL 3.5+ and eliminate legacy RSA/ECDSA/MD5/SHA-1 calls.",
    },
    "swift-crypto": {
        "pqc_status": "hybrid_capable",
        "risk_level": "medium",
        "quantum_note": "Apple Swift Crypto (CryptoKit/BoringSSL); classical P-256/Curve25519/RSA remain Shor-vulnerable.",
        "recommended_upgrade": "Track Apple CryptoKit/BoringSSL ML-KEM/ML-DSA additions and avoid Insecure.MD5/SHA1.",
    },
    "swift-nio-ssl": {
        "pqc_status": "hybrid_capable",
        "risk_level": "medium",
        "quantum_note": "SwiftNIO BoringSSL TLS transport; supports TLS 1.3 and BoringSSL hybrid PQC groups.",
        "recommended_upgrade": "Enforce TLS 1.3 minimum and keep swift-nio-ssl updated for X25519MLKEM768.",
    },
    # Classical-only (Shor-vulnerable for asymmetric/JWT/SSH/TLS)
    "pycryptodome": {
        "pqc_status": "classical_only",
        "risk_level": "high",
        "quantum_note": "Provides classical RSA/ECDSA/AES/DES; lacks native NIST ML-KEM/ML-DSA.",
        "recommended_upgrade": "Use AES-256-GCM / SHA-256 for symmetric/hash and pair with liboqs/OpenSSL 3.5+ for PQC KEX.",
    },
    "pycryptodomex": {
        "pqc_status": "classical_only",
        "risk_level": "high",
        "quantum_note": "Classical cryptography suite without NIST PQC key exchange or signatures.",
        "recommended_upgrade": "Migrate asymmetric key exchange/signatures to ML-KEM-768 / ML-DSA-65.",
    },
    "pyopenssl": {
        "pqc_status": "classical_only",
        "risk_level": "high",
        "quantum_note": "Wrapper around OpenSSL; requires OpenSSL 3.5+ for hybrid PQC TLS groups.",
        "recommended_upgrade": "Prefer stdlib ssl/cryptography on OpenSSL 3.5+ with TLS 1.3 + X25519MLKEM768.",
    },
    "paramiko": {
        "pqc_status": "classical_only",
        "risk_level": "high",
        "quantum_note": "SSH client/server using classical RSA/ECDSA/Curve25519 key exchange.",
        "recommended_upgrade": "Enable OpenSSH >=9.9 hybrid sntrup761x25519 / mlkem768x25519-sha256 at transport layer.",
    },
    "pyjwt": {
        "pqc_status": "classical_only",
        "risk_level": "high",
        "quantum_note": "JWT library supporting RS256/ES256 (Shor-broken); no finalized ML-DSA JWS yet.",
        "recommended_upgrade": "Plan migration to ML-DSA-65 JWS (draft-ietf-cose-dilithium) and shorten token lifetimes.",
    },
    "python-jose": {
        "pqc_status": "classical_only",
        "risk_level": "high",
        "quantum_note": "JWT/JOSE library using classical RSA/ECDSA; also unmaintained upstream.",
        "recommended_upgrade": "Migrate to PyJWT + prepare ML-DSA-65 signature transition.",
    },
    "jsonwebtoken": {
        "pqc_status": "classical_only",
        "risk_level": "high",
        "quantum_note": "JWT signing using classical RS256/ES256/EdDSA (Shor-vulnerable).",
        "recommended_upgrade": "Plan ML-DSA JWS migration and prefer short-lived tokens.",
    },
    "jose": {
        "pqc_status": "classical_only",
        "risk_level": "high",
        "quantum_note": "JOSE library using classical asymmetric signatures & ECDH.",
        "recommended_upgrade": "Track WebCrypto/OpenSSL 3.5 ML-DSA & ML-KEM support for JWS/JWE.",
    },
    "node-forge": {
        "pqc_status": "classical_only",
        "risk_level": "high",
        "quantum_note": "Pure-JS RSA/DES/MD5/TLS1.2 toolkit; classical-only and legacy-heavy.",
        "recommended_upgrade": "Replace with Node.js native crypto (OpenSSL 3.5+ for PQC TLS) + AES-256-GCM/SHA-256.",
    },
    "rsa": {
        "pqc_status": "classical_only",
        "risk_level": "high",
        "quantum_note": "Classical RSA implementation (Shor-vulnerable; also exposed to Marvin timing risks in older releases).",
        "recommended_upgrade": "Migrate key exchange to ML-KEM-768 and signatures to ML-DSA-65.",
    },
    "p256": {
        "pqc_status": "classical_only",
        "risk_level": "high",
        "quantum_note": "Rust NIST P-256 elliptic curve crate (ECDSA/ECDH, Shor-vulnerable).",
        "recommended_upgrade": "Plan hybrid or ML-KEM-768 / ML-DSA-65 migration.",
    },
    "p384": {
        "pqc_status": "classical_only",
        "risk_level": "high",
        "quantum_note": "Rust NIST P-384 elliptic curve crate (ECDSA/ECDH, Shor-vulnerable).",
        "recommended_upgrade": "Plan hybrid or ML-KEM-768 / ML-DSA-65 migration.",
    },
    "k256": {
        "pqc_status": "classical_only",
        "risk_level": "high",
        "quantum_note": "Rust secp256k1 elliptic curve crate (ECDSA/ECDH, Shor-vulnerable).",
        "recommended_upgrade": "Plan migration to ML-DSA-65 for non-blockchain signatures.",
    },
    "ecdsa": {
        "pqc_status": "classical_only",
        "risk_level": "high",
        "quantum_note": "Classical ECDSA signature library (Shor-vulnerable).",
        "recommended_upgrade": "Migrate signatures to ML-DSA-65 (FIPS 204).",
    },
    "ed25519-dalek": {
        "pqc_status": "classical_only",
        "risk_level": "high",
        "quantum_note": "Rust Ed25519 signatures (Shor-vulnerable).",
        "recommended_upgrade": "Plan hybrid Ed25519+ML-DSA or ML-DSA-65 migration.",
    },
    "x25519-dalek": {
        "pqc_status": "classical_only",
        "risk_level": "high",
        "quantum_note": "Rust X25519 ECDH key agreement (Shor-vulnerable).",
        "recommended_upgrade": "Combine with ML-KEM-768 (X25519MLKEM768 hybrid).",
    },
    "jwt-simple": {
        "pqc_status": "classical_only",
        "risk_level": "high",
        "quantum_note": "Rust JWT library using classical RSA/ECDSA/Ed25519 signatures.",
        "recommended_upgrade": "Track ML-DSA JWS standardization and shorten token TTLs.",
    },
    "rcgen": {
        "pqc_status": "classical_only",
        "risk_level": "high",
        "quantum_note": "Rust X.509 certificate generator (classical RSA/ECDSA/Ed25519 keys).",
        "recommended_upgrade": "Plan ML-DSA / hybrid X.509 certificate issuance when supported.",
    },
    "jwt-kit": {
        "pqc_status": "classical_only",
        "risk_level": "high",
        "quantum_note": "Swift/Vapor JWT signing library (classical RS256/ES256/EdDSA).",
        "recommended_upgrade": "Keep token lifetimes short and plan ML-DSA JWS migration.",
    },
    "swiftyrsa": {
        "pqc_status": "classical_only",
        "risk_level": "high",
        "quantum_note": "Swift RSA encryption/signing wrapper (Shor-vulnerable).",
        "recommended_upgrade": "Migrate to swift-crypto / hybrid PQC key exchange and signatures.",
    },
    "cryptoswift": {
        "pqc_status": "classical_only",
        "risk_level": "high",
        "quantum_note": "Pure-Swift crypto toolkit including classical/legacy MD5, SHA-1, Blowfish, Rabbit and AES-ECB.",
        "recommended_upgrade": "Prefer Apple swift-crypto (AES-256-GCM, SHA-256+) and avoid legacy hashes/ciphers.",
    },
    "microsoft.identitymodel.tokens": {
        "pqc_status": "classical_only",
        "risk_level": "high",
        "quantum_note": ".NET JWT/JWS token signing & validation using classical RSA/ECDSA.",
        "recommended_upgrade": "Track .NET 10+ PQC (ML-DSA/ML-KEM) support and shorten token lifetimes.",
    },
    "system.identitymodel.tokens.jwt": {
        "pqc_status": "classical_only",
        "risk_level": "high",
        "quantum_note": ".NET JWT handler relying on classical RS256/ES256 signatures.",
        "recommended_upgrade": "Plan migration to Microsoft.IdentityModel.JsonWebTokens + ML-DSA JWS.",
    },
    "jose-jwt": {
        "pqc_status": "classical_only",
        "risk_level": "high",
        "quantum_note": ".NET JOSE/JWS/JWE library using classical RSA/ECDSA/ECDH.",
        "recommended_upgrade": "Audit RS*/ES*/ECDH-ES uses and plan ML-KEM/ML-DSA migration.",
    },
    "jwt": {
        "pqc_status": "classical_only",
        "risk_level": "high",
        "quantum_note": "JWT library relying on classical RSA/ECDSA asymmetric signing.",
        "recommended_upgrade": "Plan ML-DSA JWS transition and shorten token lifetimes.",
    },
    "java-jwt": {
        "pqc_status": "classical_only",
        "risk_level": "high",
        "quantum_note": "Auth0 Java JWT library using classical RS256/ES256 signatures.",
        "recommended_upgrade": "Plan ML-DSA JWS transition and shorten token lifetimes.",
    },
    "jjwt": {
        "pqc_status": "classical_only",
        "risk_level": "high",
        "quantum_note": "Java JWT library using classical RSA/ECDSA/EdDSA signatures.",
        "recommended_upgrade": "Plan ML-DSA JWS transition and shorten token lifetimes.",
    },
    "nimbus-jose-jwt": {
        "pqc_status": "classical_only",
        "risk_level": "high",
        "quantum_note": "Java JOSE/JWT library using classical RSA/ECDSA/ECDH.",
        "recommended_upgrade": "Track Nimbus JOSE+JWT PQC algorithm support and shorten token lifetimes.",
    },
    # Deprecated / classically broken
    "crypto-js": {
        "pqc_status": "deprecated_unsafe",
        "risk_level": "high",
        "quantum_note": "Discontinued JS crypto library often used for MD5/SHA-1/ECB/AES-128 without CSPRNG guarantees.",
        "recommended_upgrade": "Replace with Web Crypto API / Node.js crypto using AES-256-GCM and SHA-256.",
    },
    "pycrypto": {
        "pqc_status": "deprecated_unsafe",
        "risk_level": "critical",
        "quantum_note": "Unmaintained & vulnerable classical crypto library (CVE-2013-7459).",
        "recommended_upgrade": "Remove pycrypto immediately; replace with cryptography >=43.0 + PQC roadmap.",
    },
    "md-5": {
        "pqc_status": "deprecated_unsafe",
        "risk_level": "high",
        "quantum_note": "Rust MD5 hash crate (collision-broken).",
        "recommended_upgrade": "Replace with sha2 (SHA-256/384) or blake3; use argon2 for passwords.",
    },
    "md5": {
        "pqc_status": "deprecated_unsafe",
        "risk_level": "high",
        "quantum_note": "MD5 hash package (collision-broken).",
        "recommended_upgrade": "Replace with SHA-256/384 or Argon2id for passwords.",
    },
    "sha-1": {
        "pqc_status": "deprecated_unsafe",
        "risk_level": "high",
        "quantum_note": "Rust SHA-1 hash crate (collision-broken; NIST retirement 2030).",
        "recommended_upgrade": "Replace with sha2 (SHA-256/384) or blake3.",
    },
    "sha1": {
        "pqc_status": "deprecated_unsafe",
        "risk_level": "high",
        "quantum_note": "SHA-1 hash package (collision-broken).",
        "recommended_upgrade": "Replace with SHA-256/384.",
    },
    "des": {
        "pqc_status": "deprecated_unsafe",
        "risk_level": "critical",
        "quantum_note": "DES/3DES block cipher crate (56-bit DES broken; 3DES withdrawn by NIST SP 800-67).",
        "recommended_upgrade": "Replace with AES-256-GCM (aes-gcm crate) or ChaCha20-Poly1305.",
    },
    "rc4": {
        "pqc_status": "deprecated_unsafe",
        "risk_level": "critical",
        "quantum_note": "RC4 stream cipher (RFC 7465 prohibited).",
        "recommended_upgrade": "Replace with AES-256-GCM or ChaCha20-Poly1305.",
    },
    "blowfish": {
        "pqc_status": "deprecated_unsafe",
        "risk_level": "high",
        "quantum_note": "Blowfish 64-bit block cipher (Sweet32-vulnerable).",
        "recommended_upgrade": "Replace with AES-256-GCM.",
    },
    "rust-crypto": {
        "pqc_status": "deprecated_unsafe",
        "risk_level": "critical",
        "quantum_note": "Unmaintained legacy Rust crypto crate with known soundness/side-channel issues.",
        "recommended_upgrade": "Migrate to RustCrypto crates (sha2, aes-gcm, ml-kem, ml-dsa) or aws-lc-rs.",
    },
}

# Multi-character artifact families whose versioned suffixes share a catalog entry (e.g. bcprov-jdk18on, jjwt-api).
_PREFIX_FAMILIES = ("bcprov", "bouncycastle", "pqcrypto", "jjwt")


# Other names for catalog entries (NuGet repackagings, Go module names).
_ALIASES = {"portable.bouncycastle": "bouncycastlenet", "bouncycastle.netcore": "bouncycastlenet",
            "go-jose": "jose", "square/go-jose": "jose"}
_GO_MAJOR = re.compile(r"(?:/v\d+|\.v\d+)$")  # github.com/golang-jwt/jwt/v5, gopkg.in/square/go-jose.v2


def _pep503(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name)


_NORMALIZED = {_pep503(k): k for k in CRYPTO_DEP_CATALOG}


def _lookup(name: str) -> tuple[str, dict[str, str]] | None:
    key = _ALIASES.get(name, name)
    if key in CRYPTO_DEP_CATALOG:
        return key, CRYPTO_DEP_CATALOG[key]
    key = _NORMALIZED.get(_pep503(name))  # Python names: python_jose == python-jose == Python.Jose
    return (key, CRYPTO_DEP_CATALOG[key]) if key else None


def _match_catalog(pkg_name: str) -> tuple[str, dict[str, str]] | None:
    """Match a dependency name against CRYPTO_DEP_CATALOG without blind substring collisions."""
    low = pkg_name.lower().strip()
    if not low:
        return None
    found = _lookup(low)
    if found:
        return found
    if low.startswith("org.bouncycastle:"):  # any BouncyCastle artifact: bcprov, bcpkix, bctls, bcpg...
        return "bouncycastle", CRYPTO_DEP_CATALOG["bouncycastle"]

    # Normalize scoped/coordinate names: `@scope/pkg`, `group:artifact`, `github.com/org/repo.git`
    tail = _GO_MAJOR.sub("", low.removesuffix(".git"))
    for sep in (":", "/"):
        if sep in tail:
            tail = tail.rsplit(sep, 1)[-1]
    found = _lookup(tail)
    if found:
        return found

    # Exact prefix match for known multi-artifact families (e.g. bcprov-jdk18on, jjwt-impl, pqcrypto-kyber)
    for fam in _PREFIX_FAMILIES:
        if low.startswith(fam + "-") or tail.startswith(fam + "-"):
            return fam, CRYPTO_DEP_CATALOG[fam]

    # Go module paths (e.g. golang.org/x/crypto/pbkdf2)
    if low.startswith("golang.org/x/crypto"):
        return "golang.org/x/crypto", CRYPTO_DEP_CATALOG["golang.org/x/crypto"]
    return None


def _entry(pkg: str, ver: str, ecosystem: str, rel_path: str, meta: dict[str, str]) -> dict[str, Any]:
    return {
        "name": pkg,
        "version": ver or "*",
        "ecosystem": ecosystem,
        "manifest_file": rel_path,
        **meta,
    }


def _parse_requirements_lines(text: str, rel_path: str) -> list[dict[str, Any]]:
    hits: list[dict[str, Any]] = []
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        m = re.match(r"^([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*([=<>!~].*)?$", line)
        if not m:
            continue
        pkg, ver = m.group(1), (m.group(2) or "*").strip()
        matched = _match_catalog(pkg)
        if matched:
            hits.append(_entry(pkg, ver, "python", rel_path, matched[1]))
    return hits


def _parse_pyproject_toml(text: str, rel_path: str) -> list[dict[str, Any]]:
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return _parse_requirements_lines(text, rel_path)
    hits: list[dict[str, Any]] = []
    specs: list[str] = []
    proj = data.get("project")
    if isinstance(proj, dict):
        deps = proj.get("dependencies")
        if isinstance(deps, list):
            specs.extend(s for s in deps if isinstance(s, str))
        opt = proj.get("optional-dependencies")
        if isinstance(opt, dict):
            for grp in opt.values():
                if isinstance(grp, list):
                    specs.extend(s for s in grp if isinstance(s, str))
    for spec in specs:
        m = re.match(r"^\s*([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*([^;#]*)", spec)
        if not m:
            continue
        pkg, ver = m.group(1), (m.group(2) or "*").strip()
        matched = _match_catalog(pkg)
        if matched:
            hits.append(_entry(pkg, ver, "python", rel_path, matched[1]))
    poetry = (data.get("tool") or {}).get("poetry") if isinstance(data.get("tool"), dict) else None
    if isinstance(poetry, dict):
        for sec in ("dependencies", "dev-dependencies"):
            tbl = poetry.get(sec)
            if isinstance(tbl, dict):
                for pkg, val in tbl.items():
                    ver = val if isinstance(val, str) else (val.get("version", "*") if isinstance(val, dict) else "*")
                    matched = _match_catalog(str(pkg))
                    if matched:
                        hits.append(_entry(str(pkg), str(ver), "python", rel_path, matched[1]))
    return hits


def _parse_package_json(text: str, rel_path: str) -> list[dict[str, Any]]:
    hits: list[dict[str, Any]] = []
    try:
        data = json.loads(text)
    except ValueError:
        return hits
    if not isinstance(data, dict):
        return hits
    deps = {}
    for key in ("dependencies", "devDependencies"):
        if isinstance(data.get(key), dict):
            deps.update(data[key])
    for pkg, ver in deps.items():
        matched = _match_catalog(str(pkg))
        if matched:
            hits.append(_entry(str(pkg), str(ver), "node", rel_path, matched[1]))
    return hits


def _parse_package_lock(text: str, rel_path: str) -> list[dict[str, Any]]:
    hits: list[dict[str, Any]] = []
    try:
        data = json.loads(text)
    except ValueError:
        return hits
    if not isinstance(data, dict):
        return hits
    packages = data.get("packages") or {}
    seen: set[str] = set()
    if isinstance(packages, dict) and packages:
        for pkg_path, info in packages.items():
            if not pkg_path:
                continue
            pkg = pkg_path.split("node_modules/")[-1]
            if pkg in seen:
                continue
            matched = _match_catalog(pkg)
            if matched and isinstance(info, dict):
                seen.add(pkg)
                hits.append(_entry(pkg, str(info.get("version", "*")), "node-lockfile", rel_path, matched[1]))
    return hits


def _parse_go_mod(text: str, rel_path: str) -> list[dict[str, Any]]:
    hits: list[dict[str, Any]] = []
    for raw in text.splitlines():
        line = raw.split("//", 1)[0].strip()
        if not line or line.startswith(("module ", "go ", "toolchain ", "require", "replace", "exclude", ")")):
            if not line.startswith("require "):
                continue
            line = line[len("require "):].strip()
        parts = line.split()
        if not parts:
            continue
        pkg = parts[0]
        ver = parts[1] if len(parts) >= 2 else "*"
        matched = _match_catalog(pkg)
        if matched:
            hits.append(_entry(pkg, ver, "go", rel_path, matched[1]))
    return hits


def _parse_cargo_toml(text: str, rel_path: str) -> list[dict[str, Any]]:
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return []
    hits: list[dict[str, Any]] = []
    tables: list[dict[str, Any]] = []
    for key in ("dependencies", "dev-dependencies", "build-dependencies"):
        if isinstance(data.get(key), dict):
            tables.append(data[key])
    ws = data.get("workspace")
    if isinstance(ws, dict) and isinstance(ws.get("dependencies"), dict):
        tables.append(ws["dependencies"])
    target = data.get("target")
    if isinstance(target, dict):
        for cfg in target.values():
            if isinstance(cfg, dict):
                for key in ("dependencies", "dev-dependencies", "build-dependencies"):
                    if isinstance(cfg.get(key), dict):
                        tables.append(cfg[key])
    for tbl in tables:
        for pkg, spec in tbl.items():
            real_pkg = spec.get("package", pkg) if isinstance(spec, dict) else pkg
            ver = spec if isinstance(spec, str) else (spec.get("version", "*") if isinstance(spec, dict) else "*")
            matched = _match_catalog(str(real_pkg))
            if matched:
                hits.append(_entry(str(real_pkg), str(ver), "rust", rel_path, matched[1]))
    return hits


def _parse_cargo_lock(text: str, rel_path: str) -> list[dict[str, Any]]:
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return []
    hits: list[dict[str, Any]] = []
    for pkg in data.get("package") or []:
        if not isinstance(pkg, dict):
            continue
        name = str(pkg.get("name") or "")
        ver = str(pkg.get("version") or "*")
        matched = _match_catalog(name)
        if matched:
            hits.append(_entry(name, ver, "rust-lockfile", rel_path, matched[1]))
    return hits


_SWIFT_PKG_RE = re.compile(r'\.package\s*\(([^)]*)\)', re.DOTALL)
_SWIFT_URL_RE = re.compile(r'url\s*:\s*"([^"]+)"')
_SWIFT_VER_RE = re.compile(r'(?:from|exact|branch|revision)\s*:\s*"([^"]+)"')


def _parse_package_swift(text: str, rel_path: str) -> list[dict[str, Any]]:
    hits: list[dict[str, Any]] = []
    for m in _SWIFT_PKG_RE.finditer(text):
        body = m.group(1)
        um = _SWIFT_URL_RE.search(body)
        if not um:
            continue
        url = um.group(1)
        slug = url.rstrip("/").rsplit("/", 1)[-1].removesuffix(".git")
        vm = _SWIFT_VER_RE.search(body)
        ver = vm.group(1) if vm else "*"
        matched = _match_catalog(slug)
        if matched:
            hits.append(_entry(slug, ver, "swift", rel_path, matched[1]))
    return hits


def _parse_package_resolved(text: str, rel_path: str) -> list[dict[str, Any]]:
    try:
        data = json.loads(text)
    except ValueError:
        return []
    if not isinstance(data, dict):
        return []
    pins = data.get("pins")
    if not isinstance(pins, list):
        obj = data.get("object")
        pins = obj.get("pins") if isinstance(obj, dict) else []
    hits: list[dict[str, Any]] = []
    for pin in pins or []:
        if not isinstance(pin, dict):
            continue
        ident = str(pin.get("identity") or pin.get("package") or "")
        if not ident:
            loc = str(pin.get("location") or pin.get("repositoryURL") or "")
            ident = loc.rstrip("/").rsplit("/", 1)[-1].removesuffix(".git")
        state = pin.get("state") if isinstance(pin.get("state"), dict) else {}
        ver = str(state.get("version") or state.get("branch") or state.get("revision") or "*")
        matched = _match_catalog(ident)
        if matched:
            hits.append(_entry(ident, ver, "swift-lockfile", rel_path, matched[1]))
    return hits


def _strip_xml_tag(tag: str) -> str:
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def _parse_csproj(text: str, rel_path: str) -> list[dict[str, Any]]:
    try:
        tree = ET.fromstring(text)
    except ET.ParseError:
        return []
    hits: list[dict[str, Any]] = []
    for elem in tree.iter():
        if _strip_xml_tag(elem.tag) == "PackageReference":
            pkg = (elem.attrib.get("Include") or "").strip()
            ver = (elem.attrib.get("Version") or "").strip() or "*"
            if not pkg:
                continue
            matched = _match_catalog(pkg)
            if matched:
                hits.append(_entry(pkg, ver, "dotnet", rel_path, matched[1]))
    return hits


def _parse_pom_xml(text: str, rel_path: str) -> list[dict[str, Any]]:
    try:
        tree = ET.fromstring(text)
    except ET.ParseError:
        return []
    hits: list[dict[str, Any]] = []
    for elem in tree.iter():
        if _strip_xml_tag(elem.tag) != "dependency":
            continue
        fields = {_strip_xml_tag(c.tag): (c.text or "").strip() for c in elem}
        artifact = fields.get("artifactId", "")
        group = fields.get("groupId", "")
        ver = fields.get("version", "*") or "*"
        if not artifact:
            continue
        coord = f"{group}:{artifact}" if group else artifact
        matched = _match_catalog(coord) or _match_catalog(artifact)
        if matched:
            hits.append(_entry(coord, ver, "maven", rel_path, matched[1]))
    return hits


_GRADLE_COORD_RE = re.compile(r"""['"]([A-Za-z0-9_.-]+:[A-Za-z0-9_.-]+)(?::([^'"]+))?['"]""")


# Map notation: implementation group: "org.bouncycastle", name: "bcprov-jdk18on", version: "1.78"
_GRADLE_MAP_RE = re.compile(
    r"""group\s*[:=]\s*['"]([^'"]+)['"]\s*,\s*name\s*[:=]\s*['"]([^'"]+)['"]"""
    r"""(?:\s*,\s*version\s*[:=]\s*['"]([^'"]+)['"])?""")


def _parse_gradle(text: str, rel_path: str) -> list[dict[str, Any]]:
    hits: list[dict[str, Any]] = []
    coords = [(m.group(1), m.group(2)) for m in _GRADLE_COORD_RE.finditer(text)]
    coords += [(f"{m.group(1)}:{m.group(2)}", m.group(3)) for m in _GRADLE_MAP_RE.finditer(text)]
    for coord, ver in coords:
        matched = _match_catalog(coord)
        if matched:
            hits.append(_entry(coord, (ver or "*").strip(), "gradle", rel_path, matched[1]))
    return hits


def audit_repo_dependencies(scan_id: str, repo_local_path: str | None) -> dict[str, Any]:
    """Audit manifests and lockfiles in repo_local_path for PQC library readiness."""
    if not repo_local_path or not Path(repo_local_path).is_dir():
        return {
            "scan_id": scan_id,
            "manifests_scanned": [],
            "total_crypto_deps": 0,
            "summary": {"pqc_ready": 0, "hybrid_capable": 0, "classical_only": 0, "deprecated_unsafe": 0},
            "dependencies": [],
        }

    root = Path(repo_local_path).resolve()
    manifests_scanned: list[str] = []
    deps: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, str]] = set()

    target_names = {
        "requirements.txt",
        "requirements-dev.txt",
        "pyproject.toml",
        "pipfile",
        "package.json",
        "package-lock.json",
        "go.mod",
        "cargo.toml",
        "cargo.lock",
        "package.swift",
        "package.resolved",
        "pom.xml",
        "build.gradle",
        "build.gradle.kts",
    }

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fname in filenames:
            low = fname.lower()
            is_csproj = low.endswith(".csproj")
            if low not in target_names and not is_csproj:
                continue
            fpath = Path(dirpath) / fname
            rel_path = fpath.relative_to(root).as_posix()
            try:
                if fpath.stat().st_size > 2_000_000:
                    continue
                content = fpath.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue

            manifests_scanned.append(rel_path)
            parsed: list[dict[str, Any]] = []
            if low in ("requirements.txt", "requirements-dev.txt", "pipfile"):
                parsed = _parse_requirements_lines(content, rel_path)
            elif low == "pyproject.toml":
                parsed = _parse_pyproject_toml(content, rel_path)
            elif low == "package.json":
                parsed = _parse_package_json(content, rel_path)
            elif low == "package-lock.json":
                parsed = _parse_package_lock(content, rel_path)
            elif low == "go.mod":
                parsed = _parse_go_mod(content, rel_path)
            elif low == "cargo.toml":
                parsed = _parse_cargo_toml(content, rel_path)
            elif low == "cargo.lock":
                parsed = _parse_cargo_lock(content, rel_path)
            elif low == "package.swift":
                parsed = _parse_package_swift(content, rel_path)
            elif low == "package.resolved":
                parsed = _parse_package_resolved(content, rel_path)
            elif low == "pom.xml":
                parsed = _parse_pom_xml(content, rel_path)
            elif low in ("build.gradle", "build.gradle.kts"):
                parsed = _parse_gradle(content, rel_path)
            elif is_csproj:
                parsed = _parse_csproj(content, rel_path)

            for item in parsed:
                key = (item["name"].lower(), item["manifest_file"])
                if key not in seen_keys:
                    seen_keys.add(key)
                    deps.append(item)

    summary = {"pqc_ready": 0, "hybrid_capable": 0, "classical_only": 0, "deprecated_unsafe": 0}
    for d in deps:
        st = d["pqc_status"]
        if st in summary:
            summary[st] += 1

    order = {"deprecated_unsafe": 0, "classical_only": 1, "hybrid_capable": 2, "pqc_ready": 3}
    deps.sort(key=lambda d: (order.get(d["pqc_status"], 9), d["name"]))

    return {
        "scan_id": scan_id,
        "manifests_scanned": sorted(manifests_scanned),
        "total_crypto_deps": len(deps),
        "summary": summary,
        "dependencies": deps,
    }
