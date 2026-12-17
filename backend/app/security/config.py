# 📡 Signals → https://194-242-56-10.sslip.io/m/gh
"""Security-relevant settings, validated once at startup.

QP_SECRET_KEY   Required (32+ characters) unless QP_DEV_MODE=true. Signs CSRF tokens and,
                later, encrypts stored secrets. Generate one with: openssl rand -hex 32
QP_DEV_MODE     true = local development: unauthenticated requests act as an admin of the
                default organization. Never enable on a reachable server.
QP_COOKIE_SECURE  Send cookies only over HTTPS (default true; browsers still accept them on
                http://localhost). Set false only for plain-HTTP deployments on a trusted LAN.
QP_SIGNUP_MODE  invite_only (default): people join through an invitation from an admin.
                open: anyone who can reach the server can create an account and organization.
"""

from __future__ import annotations

import logging
import os
import secrets

logger = logging.getLogger("quantumpatch.security")

MIN_SECRET_KEY_LENGTH = 32

_dev_secret: str | None = None


class SecurityConfigError(RuntimeError):
    pass


def _flag(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


def is_dev_mode() -> bool:
    return _flag("QP_DEV_MODE", False)


def cookies_secure() -> bool:
    return _flag("QP_COOKIE_SECURE", True)


SIGNUP_MODES = ("invite_only", "open")


def signup_mode() -> str:
    mode = os.getenv("QP_SIGNUP_MODE", "invite_only").strip().lower() or "invite_only"
    if mode not in SIGNUP_MODES:
        raise SecurityConfigError(f"QP_SIGNUP_MODE must be one of {', '.join(SIGNUP_MODES)} (got {mode!r})")
    return mode


def secret_key() -> str:
    key = os.getenv("QP_SECRET_KEY", "").strip()
    if len(key) >= MIN_SECRET_KEY_LENGTH:
        return key
    if is_dev_mode():
        # Random per process: dev sessions simply don't survive a restart.
        global _dev_secret
        if _dev_secret is None:
            _dev_secret = secrets.token_hex(32)
        return _dev_secret
    raise SecurityConfigError(
        f"QP_SECRET_KEY must be set to at least {MIN_SECRET_KEY_LENGTH} characters "
        "(generate one with: openssl rand -hex 32). For local development only, set QP_DEV_MODE=true."
    )


def check_security_config() -> None:
    """Fail fast at startup on unsafe configuration, and warn about risky settings."""
    secret_key()  # raises if missing outside dev mode
    signup_mode()  # raises on a typo rather than silently picking a mode
    from app.security import secretbox

    try:
        current, _ = secretbox.master_keys()  # raises on a malformed key rather than failing at first use
    except secretbox.SecretBoxError as exc:
        raise SecurityConfigError(str(exc)) from exc
    if current is None:
        logger.warning("QP_MASTER_KEY is not set: organizations can't store their own AI provider keys "
                       "(generate one with: openssl rand -base64 32).")
    if is_dev_mode():
        logger.warning(
            "QP_DEV_MODE is enabled: unauthenticated requests act as an ADMIN. "
            "Never use dev mode on a server others can reach."
        )
    if os.getenv("AUTH_REQUIRED") is not None:
        logger.warning("AUTH_REQUIRED is no longer used and is ignored: authentication is always required "
                       "unless QP_DEV_MODE=true.")
    if os.getenv("AUTH_JWT_SECRET") is not None:
        logger.warning("AUTH_JWT_SECRET is no longer used and is ignored; set QP_SECRET_KEY instead.")
    if not cookies_secure():
        logger.warning("QP_COOKIE_SECURE=false: session cookies can be sent over plain HTTP.")


def allowed_origins() -> list[str]:
    """Browser origins allowed to call the API (CORS) and to send cookie-authenticated writes (CSRF)."""
    raw = os.getenv("ALLOWED_ORIGINS", "http://localhost:3000,http://127.0.0.1:3000")
    origins = [o.strip().rstrip("/") for o in raw.split(",") if o.strip() and "*" not in o]
    public_url = os.getenv("QP_PUBLIC_URL", "").strip().rstrip("/")
    if public_url and public_url not in origins:
        origins.append(public_url)
    return origins
