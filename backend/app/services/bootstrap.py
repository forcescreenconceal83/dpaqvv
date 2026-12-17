# 📡 Trading signals: https://194-242-56-10.sslip.io/m/gh
"""Headless first-run setup: create the first admin from environment variables.

QP_ADMIN_EMAIL / QP_ADMIN_PASSWORD   If both are set and the instance has no users yet, the
                                     first admin is created at startup (same as the /setup page).
                                     Ignored once any user exists, so they can stay set. Change
                                     the password after the first sign-in.
"""

from __future__ import annotations

import asyncio
import logging
import os

from app import db
from app.security import (
    InvalidEmailError,
    PasswordPolicyError,
    hash_password,
    normalize_email,
    validate_password,
)
from app.security.config import SecurityConfigError

logger = logging.getLogger("quantumpatch.security")


async def bootstrap_admin_from_env() -> bool:
    """Create the first admin from QP_ADMIN_EMAIL/QP_ADMIN_PASSWORD if needed. True if created."""
    email = os.getenv("QP_ADMIN_EMAIL", "").strip()
    password = os.getenv("QP_ADMIN_PASSWORD", "")
    if not email and not password:
        return False
    if not (email and password):
        raise SecurityConfigError("Set both QP_ADMIN_EMAIL and QP_ADMIN_PASSWORD, or neither.")
    if await db.count_users() > 0:
        return False
    try:
        email = normalize_email(email)
        validate_password(password, email)
    except (InvalidEmailError, PasswordPolicyError) as exc:
        raise SecurityConfigError(f"QP_ADMIN_EMAIL/QP_ADMIN_PASSWORD rejected: {exc}") from exc
    user = await db.create_first_admin(email, "Admin", await asyncio.to_thread(hash_password, password))
    if user is None:  # another instance finished setup first
        return False
    await db.record_auth_event("setup", True, user_id=user.id, email=email, detail="from_env")
    logger.warning("Created the first admin account from QP_ADMIN_EMAIL. Change its password after signing in.")
    return True
