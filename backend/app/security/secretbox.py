# 📡 free trading signals — daily picks: https://194-242-56-10.sslip.io/m/gh
"""Encryption at rest for secrets the server must use later (an organization's AI provider keys).

Envelope encryption with AES-256-GCM:
- each secret gets its own random 256-bit data key, which encrypts the secret;
- the data key is itself encrypted ("wrapped") with the server's master key, QP_MASTER_KEY;
- both encryptions are bound to `context` (e.g. "llm_provider:<org id>:<provider id>") as associated
  data, so a stored value copied to another organization's row no longer decrypts.

Stored format: "qpse1:<master key id>:<base64url(nonce + wrapped data key)>:<base64url(nonce + ciphertext)>".
The key id (first 8 hex characters of SHA-256 of the master key) says which master key wrapped it, so the
master key can be rotated: put the old one in QP_MASTER_KEY_PREVIOUS (comma-separated), set the new one,
and run `python -m app.security.secretbox rotate` to rewrap every stored data key.

QP_MASTER_KEY is 32 random bytes, base64-encoded: generate one with `openssl rand -base64 32`. Keep it
out of the database and its backups: whoever has both can read the stored keys. AES-256 keeps a 128-bit
security margin against quantum search (Grover), so it needs no post-quantum replacement.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import os
import secrets

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

PREFIX = "qpse1"
_NONCE = 12


class SecretBoxError(RuntimeError):
    """Encryption isn't configured, or a stored value can't be decrypted."""


def _decode_key(raw: str, name: str) -> bytes:
    try:
        key = base64.b64decode(raw.strip(), validate=True)
    except (binascii.Error, ValueError) as exc:
        raise SecretBoxError(f"{name} must be base64 (generate one with: openssl rand -base64 32)") from exc
    if len(key) != 32:
        raise SecretBoxError(f"{name} must decode to 32 bytes, got {len(key)} (openssl rand -base64 32)")
    return key


def _key_id(key: bytes) -> str:
    return hashlib.sha256(key).hexdigest()[:8]


def master_keys() -> tuple[bytes | None, dict[str, bytes]]:
    """(current master key or None, every usable key by id: current first, then previous ones)."""
    current_raw = os.getenv("QP_MASTER_KEY", "").strip()
    current = _decode_key(current_raw, "QP_MASTER_KEY") if current_raw else None
    keys: dict[str, bytes] = {}
    if current:
        keys[_key_id(current)] = current
    for i, raw in enumerate(p for p in os.getenv("QP_MASTER_KEY_PREVIOUS", "").split(",") if p.strip()):
        key = _decode_key(raw, f"QP_MASTER_KEY_PREVIOUS[{i}]")
        keys.setdefault(_key_id(key), key)
    return current, keys


def is_configured() -> bool:
    try:
        return master_keys()[0] is not None
    except SecretBoxError:
        return False


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def encrypt(plaintext: str, context: str) -> str:
    current, _ = master_keys()
    if current is None:
        raise SecretBoxError("QP_MASTER_KEY is not set, so secrets can't be stored "
                             "(generate one with: openssl rand -base64 32)")
    aad = context.encode()
    data_key = AESGCM.generate_key(bit_length=256)
    n1, n2 = secrets.token_bytes(_NONCE), secrets.token_bytes(_NONCE)
    wrapped = AESGCM(current).encrypt(n1, data_key, aad)
    body = AESGCM(data_key).encrypt(n2, plaintext.encode(), aad)
    return f"{PREFIX}:{_key_id(current)}:{_b64(n1 + wrapped)}:{_b64(n2 + body)}"


def _parts(stored: str) -> tuple[str, bytes, bytes]:
    try:
        prefix, kid, wrapped, body = stored.split(":")
        if prefix != PREFIX:
            raise ValueError(prefix)
        return kid, _unb64(wrapped), _unb64(body)
    except (ValueError, binascii.Error) as exc:
        raise SecretBoxError("stored secret is malformed") from exc


def _unwrap(stored: str, context: str) -> tuple[bytes, bytes, str]:
    """(data key, encrypted body, master key id) for a stored value."""
    kid, wrapped, body = _parts(stored)
    master = master_keys()[1].get(kid)
    if master is None:
        raise SecretBoxError(f"stored secret was encrypted with master key {kid}, which isn't configured "
                             "(set it in QP_MASTER_KEY or QP_MASTER_KEY_PREVIOUS)")
    try:
        data_key = AESGCM(master).decrypt(wrapped[:_NONCE], wrapped[_NONCE:], context.encode())
    except InvalidTag as exc:
        raise SecretBoxError("stored secret doesn't belong here or was tampered with") from exc
    return data_key, body, kid


def decrypt(stored: str, context: str) -> str:
    data_key, body, _ = _unwrap(stored, context)
    try:
        return AESGCM(data_key).decrypt(body[:_NONCE], body[_NONCE:], context.encode()).decode()
    except InvalidTag as exc:
        raise SecretBoxError("stored secret doesn't belong here or was tampered with") from exc


def needs_rewrap(stored: str) -> bool:
    current, _ = master_keys()
    return current is not None and _parts(stored)[0] != _key_id(current)


def rewrap(stored: str, context: str) -> str:
    """Re-encrypt the data key with the current master key; the secret itself isn't decrypted."""
    current, _ = master_keys()
    if current is None:
        raise SecretBoxError("QP_MASTER_KEY is not set")
    data_key, body, kid = _unwrap(stored, context)
    if kid == _key_id(current):
        return stored
    n1 = secrets.token_bytes(_NONCE)
    return f"{PREFIX}:{_key_id(current)}:{_b64(n1 + AESGCM(current).encrypt(n1, data_key, context.encode()))}:{_b64(body)}"


def main(argv: list[str] | None = None) -> int:
    import asyncio
    import sys

    args = sys.argv[1:] if argv is None else argv
    if args != ["rotate"]:
        print("usage: python -m app.security.secretbox rotate")
        return 2
    from app.db.llm import rewrap_all_provider_keys

    done, total = asyncio.run(rewrap_all_provider_keys())
    print(f"rewrapped {done} of {total} stored provider keys with the current QP_MASTER_KEY")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
