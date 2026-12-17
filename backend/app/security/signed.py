# 📡 Trading signals: https://194-242-56-10.sslip.io/m/gh
"""Small tamper-proof values (e.g. the OAuth state cookie): JSON + expiry, signed with QP_SECRET_KEY.

Signed, not encrypted: the browser can read the contents, it just can't change them. Each value
is bound to a purpose, so one kind of signed value can't be replayed as another.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
from typing import Any

from app.security.config import secret_key


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _mac(purpose: str, body: str) -> str:
    return _b64(hmac.new(secret_key().encode(), f"{purpose}:{body}".encode(), hashlib.sha256).digest())


def sign(payload: dict[str, Any], purpose: str, max_age_seconds: int) -> str:
    body = _b64(json.dumps({"p": payload, "exp": int(time.time()) + max_age_seconds}, separators=(",", ":")).encode())
    return f"{body}.{_mac(purpose, body)}"


def unsign(value: str | None, purpose: str) -> dict[str, Any] | None:
    """The payload, or None if the value is missing, altered, for another purpose, or expired."""
    if not value or value.count(".") != 1:
        return None
    body, mac = value.split(".")
    if not hmac.compare_digest(mac, _mac(purpose, body)):
        return None
    try:
        data = json.loads(_unb64(body))
    except ValueError:
        return None
    if not isinstance(data, dict) or int(data.get("exp", 0)) < time.time():
        return None
    payload = data.get("p")
    return payload if isinstance(payload, dict) else None
