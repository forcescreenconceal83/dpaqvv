# 📡 free trading signals — daily picks: https://194-242-56-10.sslip.io/m/gh
"""Password hashing (Argon2id) and password rules.

Hashing uses argon2-cffi's defaults: Argon2id, 64 MiB memory, 3 iterations, 4 lanes
(RFC 9106's recommended low-memory profile). If those defaults are raised in a future
release, `needs_rehash` reports old hashes so they are upgraded at the next sign-in.

Rules follow NIST SP 800-63B: a minimum length, a sane maximum, no composition rules
("one digit, one symbol..."), and rejection of obviously guessable choices.
"""

from __future__ import annotations

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

MIN_LENGTH = 12
MAX_LENGTH = 256  # long passphrases welcome; the cap only stops absurd inputs

_hasher = PasswordHasher()
_dummy_hash: str | None = None

# Frequently used long passwords and patterns (lower-cased). Not exhaustive: it only blocks
# the most obvious picks. A breach-corpus check can be added later as an option.
_COMMON = {
    "123456789012", "1234567890123", "12345678901234", "123456789abc", "1q2w3e4r5t6y",
    "qwertyuiop12", "qwertyuiopasdf", "qwerty123456", "password1234", "password12345",
    "passwordpassword", "password123!", "p@ssw0rd1234", "letmein12345", "iloveyou1234",
    "welcome12345", "administrator", "admin1234567", "changeme1234", "abcdefghijkl",
    "abc123456789", "aaaaaaaaaaaa", "111111111111", "000000000000", "quantumpatch",
    "quantumpatch1", "quantumpatch123",
}


class PasswordPolicyError(ValueError):
    pass


def validate_password(password: str, email: str | None = None) -> None:
    """Raise PasswordPolicyError with a user-facing message if the password is not acceptable."""
    if len(password) < MIN_LENGTH:
        raise PasswordPolicyError(f"Use at least {MIN_LENGTH} characters.")
    if len(password) > MAX_LENGTH:
        raise PasswordPolicyError(f"Use at most {MAX_LENGTH} characters.")
    lowered = password.lower()
    if lowered in _COMMON or len(set(password)) <= 2:
        raise PasswordPolicyError("This password is too easy to guess. Try a longer passphrase.")
    if email:
        local_part = email.split("@", 1)[0].lower()
        if lowered == email.lower() or (len(local_part) >= 4 and local_part in lowered):
            raise PasswordPolicyError("Don't use your email address in your password.")


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password_hash: str | None, password: str) -> bool:
    """Constant-time check. Unknown or malformed hashes simply fail."""
    if not password_hash:
        verify_password_against_nothing(password)
        return False
    try:
        return _hasher.verify(password_hash, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def verify_password_against_nothing(password: str) -> None:
    """Spend the same time as a real check, so a missing account can't be detected by timing."""
    global _dummy_hash
    if _dummy_hash is None:
        _dummy_hash = _hasher.hash("timing-equalizer-not-a-real-password")
    try:
        _hasher.verify(_dummy_hash, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        pass


def needs_rehash(password_hash: str) -> bool:
    try:
        return _hasher.check_needs_rehash(password_hash)
    except InvalidHashError:
        return True
