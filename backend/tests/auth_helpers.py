# 📡 free trading signals — daily picks: https://194-242-56-10.sslip.io/m/gh
"""Test helpers: create signed-in users with real sessions (no shortcuts through the auth layer)."""

from __future__ import annotations

from dataclasses import dataclass

from app import db
from app.auth import CSRF_COOKIE, SESSION_COOKIE
from app.security import hash_password
from app.security.csrf import csrf_token_for

PASSWORD = "correct horse battery staple"


@dataclass
class SignedIn:
    user: db.UserRecord
    session_token: str
    session_id: str
    csrf_token: str

    def headers(self, csrf: bool = True) -> dict[str, str]:
        """What the browser sends: both cookies, plus the CSRF header the web app adds on writes."""
        result = {"Cookie": f"{SESSION_COOKIE}={self.session_token}; {CSRF_COOKIE}={self.csrf_token}"}
        if csrf:
            result["X-CSRF-Token"] = self.csrf_token
        return result


async def sign_in_new_user(email: str, org_id: str | None, role: str = "admin") -> SignedIn:
    user = await db.create_user(email, email.split("@")[0], hash_password(PASSWORD), email_verified=True)
    if org_id is not None:
        await db.add_membership(org_id, user.id, role)
    token, session = await db.create_session(user.id, org_id)
    return SignedIn(user=user, session_token=token, session_id=session.id, csrf_token=csrf_token_for(session.id))
