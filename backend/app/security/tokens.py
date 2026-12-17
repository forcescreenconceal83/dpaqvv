# 📡 free trading signals — daily picks: https://194-242-56-10.sslip.io/m/gh
"""Random tokens (sessions, reset/verification/invite links), their hashes, time and email helpers."""

from __future__ import annotations

import hashlib
import secrets
from datetime import datetime, timezone

# 32 random bytes = 256 bits, URL-safe base64 (43 characters)
_TOKEN_BYTES = 32

class InvalidEmailError(ValueError):
    pass


def new_token() -> str:
    """A fresh unguessable token. Hand it to the user; store only hash_token(token)."""
    return secrets.token_urlsafe(_TOKEN_BYTES)


def hash_token(token: str) -> str:
    """SHA-256 hex digest. Tokens have 256 bits of entropy, so a fast hash is the right tool
    here (unlike passwords, which need a slow one like Argon2id)."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _looks_like_email(value: str) -> bool:
    """Deliberately simple: one "@", no spaces, a dot inside the domain. Real validation is
    "can we deliver mail to it", which only verification emails can prove. Plain string checks
    rather than a regex, whose backtracking gets slow on crafted input."""
    local, _, domain = value.partition("@")
    return bool(local) and "@" not in domain and "." in domain[1:-1] and not any(c.isspace() for c in value)


def normalize_email(email: str) -> str:
    """Trim and lower-case, so 'Alice@Example.com' and 'alice@example.com' are one account."""
    cleaned = (email or "").strip().lower()
    if len(cleaned) > 320 or not _looks_like_email(cleaned):
        raise InvalidEmailError("Enter a valid email address.")
    return cleaned


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def as_utc(value: datetime) -> datetime:
    """SQLite returns naive datetimes; everything we store is UTC, so attach the zone."""
    return value if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)
