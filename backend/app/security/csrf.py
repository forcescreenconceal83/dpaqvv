# 📡 Signals → https://194-242-56-10.sslip.io/m/gh
"""CSRF protection for cookie-authenticated requests.

A browser sends cookies automatically, even on requests a malicious site triggers. So every
state-changing request authenticated by the session cookie must also carry an
`X-CSRF-Token` header, which another site cannot read or forge. The token is an HMAC of the
session id with QP_SECRET_KEY (no storage needed). It is handed to the web app at sign-in in
the readable `qp_csrf` cookie. As a second layer, the request's Origin must be allowed.
"""

from __future__ import annotations

import hashlib
import hmac

from app.security.config import secret_key

CSRF_HEADER = "x-csrf-token"
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})


def csrf_token_for(session_id: str) -> str:
    return hmac.new(secret_key().encode(), f"csrf:{session_id}".encode(), hashlib.sha256).hexdigest()


def csrf_token_valid(session_id: str, provided: str | None) -> bool:
    return bool(provided) and hmac.compare_digest(csrf_token_for(session_id), provided)
