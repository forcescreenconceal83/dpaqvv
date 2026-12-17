"""Manifest crypto-dependency summary extraction (root + 1 level deep)."""

from __future__ import annotations

import json
import re
from pathlib import Path

MANIFESTS = (
    "requirements.txt", "Pipfile", "pyproject.toml", "setup.py", "package.json", "pom.xml",
    "build.gradle", "build.gradle.kts", "go.mod", "Cargo.toml", "Package.swift",
    "Gemfile", "composer.json", "Dockerfile", "docker-compose.yml",
)
CRYPTO_LIBS = (
    "cryptography", "pycryptodome", "pycrypto", "pyjwt", "jwt", "jsonwebtoken", "jose", "node-forge",
    "crypto-js", "bcrypt", "argon2", "passlib", "paramiko", "pyopenssl", "bouncycastle", "bcprov",
    "golang.org/x/crypto", "openssl", "tls", "ssl", "rsa", "ecdsa", "django",
    "rustls", "ring", "aws-lc-rs", "md-5", "sha-1", "p256", "p384", "ed25519", "x25519",
    "ml-kem", "ml-dsa", "pqcrypto", "swift-crypto", "cryptoswift", "jwt-kit", "identitymodel",
)

# Whole names only: `ring` must not match spring-boot or string-utils, `ssl` not openssl-sys's neighbours.
_CRYPTO_LIB_RE = re.compile(r"(?<![a-z0-9])(?:" + "|".join(re.escape(lib) for lib in CRYPTO_LIBS) + r")(?![a-z0-9])",
                            re.IGNORECASE)


def read_manifests(repo_path: str | Path) -> dict[str, list[str]]:
    """Return {manifest_path: [crypto-relevant dependency lines]} for root + 1 level deep."""
    root = Path(repo_path).resolve()
    out: dict[str, list[str]] = {}
    patterns = (*MANIFESTS, "*.csproj")
    for depth_glob in ("", "*/"):
        for pattern in patterns:
            for p in root.glob(depth_glob + pattern):
                if not p.is_file():
                    continue
                try:
                    text = p.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    continue
                rel = p.relative_to(root).as_posix()
                if p.name == "package.json":
                    try:
                        data = json.loads(text)
                    except ValueError:
                        data = None
                    if isinstance(data, dict):
                        deps = {k: v for key in ("dependencies", "devDependencies")
                                if isinstance(data.get(key), dict) for k, v in data[key].items()}
                        lines = [f"{k}@{v}" for k, v in deps.items()]
                    else:
                        lines = text.splitlines()
                else:
                    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
                hits = [ln for ln in lines if _CRYPTO_LIB_RE.search(ln)]
                out[rel] = hits[:25]
    return out
