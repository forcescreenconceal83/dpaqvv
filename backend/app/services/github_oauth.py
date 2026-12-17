"""Sign in with GitHub (OAuth 2.0 authorization code flow with state and PKCE, via Authlib).

GITHUB_OAUTH_CLIENT_ID, GITHUB_OAUTH_CLIENT_SECRET
    From a GitHub OAuth App (Settings > Developer settings > OAuth Apps). Both set = the
    "Continue with GitHub" button appears. Its callback URL must be the redirect URL below.
GITHUB_OAUTH_REDIRECT_URL
    Optional. Default: {QP_PUBLIC_URL}/api/auth/github/callback (through the web app's /api proxy).

This is separate from the GitHub App (GITHUB_APP_*) that QuantumPatch uses to read repositories
and open pull requests: signing in never grants access to anyone's code.
"""

from __future__ import annotations

import os
from dataclasses import dataclass

from authlib.integrations.httpx_client import AsyncOAuth2Client

from app.services.email import public_url

AUTHORIZE_URL = "https://github.com/login/oauth/authorize"
TOKEN_URL = "https://github.com/login/oauth/access_token"
API_URL = "https://api.github.com"
SCOPE = "read:user user:email"  # profile and email addresses only

# Tests replace this with a fake GitHub (a MockTransport of the HTTP library Authlib uses,
# httpx2 or httpx); None means the real network.
_transport: object | None = None


class GitHubOAuthError(Exception):
    pass


@dataclass(frozen=True)
class GitHubProfile:
    id: str  # GitHub's numeric user id: stable, unlike the login or emails
    login: str
    name: str
    avatar_url: str | None
    primary_email: str | None  # only if GitHub says it is verified
    verified_emails: tuple[str, ...]


def github_oauth_enabled() -> bool:
    return bool(os.getenv("GITHUB_OAUTH_CLIENT_ID", "").strip() and os.getenv("GITHUB_OAUTH_CLIENT_SECRET", "").strip())


def redirect_uri() -> str:
    return os.getenv("GITHUB_OAUTH_REDIRECT_URL", "").strip() or f"{public_url()}/api/auth/github/callback"


def _client() -> AsyncOAuth2Client:
    kwargs = {"transport": _transport} if _transport is not None else {}
    return AsyncOAuth2Client(
        os.environ["GITHUB_OAUTH_CLIENT_ID"].strip(),
        os.environ["GITHUB_OAUTH_CLIENT_SECRET"].strip(),
        scope=SCOPE,
        redirect_uri=redirect_uri(),
        code_challenge_method="S256",
        timeout=15.0,
        **kwargs,
    )


def authorization_url(state: str, code_verifier: str) -> str:
    url, _ = _client().create_authorization_url(AUTHORIZE_URL, state=state, code_verifier=code_verifier,
                                                allow_signup="true")
    return url


async def fetch_profile(code: str, code_verifier: str) -> GitHubProfile:
    """Exchange the one-time code for a token, then read the user's profile and emails."""
    try:
        async with _client() as client:
            await client.fetch_token(TOKEN_URL, code=code, code_verifier=code_verifier)
            headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
            user = (await client.get(f"{API_URL}/user", headers=headers)).raise_for_status().json()
            emails = (await client.get(f"{API_URL}/user/emails", headers=headers)).raise_for_status().json()
    except Exception as exc:  # network, bad code, revoked app, unexpected payload...
        raise GitHubOAuthError(exc.__class__.__name__) from exc
    verified = tuple(e["email"].lower() for e in emails if e.get("verified") and e.get("email"))
    primary = next((e["email"].lower() for e in emails if e.get("primary") and e.get("verified")), None)
    if not user.get("id"):
        raise GitHubOAuthError("profile without id")
    return GitHubProfile(id=str(user["id"]), login=str(user.get("login") or ""), name=str(user.get("name") or ""),
                         avatar_url=user.get("avatar_url"), primary_email=primary, verified_emails=verified)
