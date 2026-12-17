"""Security primitives for authentication: password hashing, tokens, email normalisation."""

from app.security.passwords import (
    PasswordPolicyError,
    hash_password,
    needs_rehash,
    validate_password,
    verify_password,
    verify_password_against_nothing,
)
from app.security.tokens import (
    InvalidEmailError,
    as_utc,
    hash_token,
    new_token,
    normalize_email,
    utcnow,
)

__all__ = [
    "InvalidEmailError",
    "PasswordPolicyError",
    "as_utc",
    "hash_password",
    "hash_token",
    "needs_rehash",
    "new_token",
    "normalize_email",
    "utcnow",
    "validate_password",
    "verify_password",
    "verify_password_against_nothing",
]
