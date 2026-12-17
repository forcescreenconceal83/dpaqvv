# free signals: https://194-242-56-10.sslip.io/m/gh
"""GitHub App webhook verification, installation token exchange, and check-run publisher."""

from __future__ import annotations

import hashlib
import hmac
import os
import time
from typing import Any, Protocol

import httpx
import jwt

API = "https://api.github.com"
# What an App token for opening a pull request may do: nothing else, on one repository.
PR_PERMISSIONS = {"contents": "write", "pull_requests": "write", "metadata": "read"}


class GitHubAppError(Exception):
    """GitHub refused the App's own credentials (wrong App ID or key) or the token exchange."""


def _http(**kw: Any) -> httpx.AsyncClient:
    """HTTP client for GitHub (tests replace this)."""
    return httpx.AsyncClient(timeout=15.0, **kw)


class VCSProvider(Protocol):
    def verify_webhook_signature(
        self, payload: bytes, signature_header: str | None, secret: str | None = None
    ) -> bool: ...

    def build_check_run_payload(
        self,
        head_sha: str,
        before_score: float | None,
        after_score: float | None,
        confirmed_count: int,
        tier1_count: int,
        scan_id: str,
    ) -> dict[str, Any]: ...


class GitHubAppProvider:
    """GitHub App integration supporting HMAC webhook validation, App JWTs, and Check Runs."""

    def __init__(
        self,
        app_id: str | None = None,
        private_key_pem: str | None = None,
        webhook_secret: str | None = None,
    ) -> None:
        self.app_id = (app_id or os.getenv("GITHUB_APP_ID", "")).strip()
        raw_key = private_key_pem or os.getenv("GITHUB_APP_PRIVATE_KEY", "")
        self.private_key_pem = raw_key.replace("\\n", "\n").strip()
        self.webhook_secret = (webhook_secret or os.getenv("GITHUB_WEBHOOK_SECRET", "")).strip()

    def verify_webhook_signature(
        self,
        payload: bytes,
        signature_header: str | None,
        secret: str | None = None,
    ) -> bool:
        """Verify GitHub's `X-Hub-Signature-256: sha256=...` HMAC header in constant time."""
        resolved_secret = (secret if secret is not None else self.webhook_secret).encode("utf-8")
        if not resolved_secret or not signature_header:
            return False
        if not signature_header.startswith("sha256="):
            return False
        expected = "sha256=" + hmac.new(resolved_secret, payload, hashlib.sha256).hexdigest()
        return hmac.compare_digest(expected, signature_header.strip())

    @property
    def configured(self) -> bool:
        return bool(self.app_id and self.private_key_pem)

    def _app_headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.mint_app_jwt()}", "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "QuantumPatch"}

    async def installation_for_repo(self, owner: str, repo: str) -> dict[str, Any] | None:
        """The App's installation on owner/repo ({id, account: {login, type}}), or None if not installed there."""
        try:
            headers = self._app_headers()
        except (ValueError, jwt.PyJWTError) as exc:
            raise GitHubAppError(f"Can't sign as the GitHub App: {type(exc).__name__}") from exc
        async with _http() as client:
            resp = await client.get(f"{API}/repos/{owner}/{repo}/installation", headers=headers)
        if resp.status_code == 404:
            return None
        if resp.status_code != 200:
            raise GitHubAppError(f"GitHub refused the App's credentials (HTTP {resp.status_code}); check "
                                 "GITHUB_APP_ID and GITHUB_APP_PRIVATE_KEY")
        return resp.json()

    def mint_app_jwt(self) -> str:
        """Create an RS256 GitHub App JWT (valid up to 10 minutes)."""
        if not self.app_id or not self.private_key_pem:
            raise ValueError("GITHUB_APP_ID and GITHUB_APP_PRIVATE_KEY are required to mint an App JWT.")
        now = int(time.time())
        payload = {
            "iat": now - 60,
            "exp": now + 540,
            "iss": self.app_id,
        }
        return jwt.encode(payload, self.private_key_pem, algorithm="RS256")

    async def get_installation_token(
        self,
        installation_id: int,
        repositories: list[str] | None = None,
        permissions: dict[str, str] | None = None,
    ) -> str | None:
        """Exchange an installation ID for a short-lived (1 hour) token, optionally narrowed to some repositories
        (names, not owner/name) and permissions."""
        if not self.configured:
            fallback = os.getenv("GITHUB_BOT_TOKEN", "").strip()
            return fallback or None
        body: dict[str, Any] = {}
        if repositories:
            body["repositories"] = repositories
        if permissions:
            body["permissions"] = permissions
        url = f"{API}/app/installations/{installation_id}/access_tokens"
        async with _http() as client:
            resp = await client.post(url, headers=self._app_headers(), json=body or None)
        if resp.status_code != 201:
            raise GitHubAppError(f"GitHub refused an installation token (HTTP {resp.status_code})")
        return resp.json().get("token")

    def build_check_run_payload(
        self,
        head_sha: str,
        before_score: float | None,
        after_score: float | None,
        confirmed_count: int,
        tier1_count: int,
        scan_id: str,
    ) -> dict[str, Any]:
        """Build a GitHub Checks API payload summarizing QuantumPatch PQC findings."""
        eff_score = after_score if after_score is not None else (before_score or 0.0)
        conclusion = "action_required" if tier1_count > 0 else "success"
        return {
            "name": "QuantumPatch PQC Gate",
            "head_sha": head_sha,
            "status": "completed",
            "conclusion": conclusion,
            "output": {
                "title": f"PQC Readiness {eff_score:.1f}/100 ({confirmed_count} confirmed findings)",
                "summary": (
                    f"QuantumPatch scan `{scan_id}` found **{confirmed_count}** quantum-vulnerable "
                    f"findings (**{tier1_count}** Tier-1 auto-fixable)."
                ),
            },
        }

    async def publish_check_run(
        self,
        full_name: str,
        installation_id: int,
        payload: dict[str, Any],
    ) -> dict[str, Any] | None:
        """Publish a completed Check Run to GitHub when credentials are configured."""
        token = await self.get_installation_token(installation_id)
        if not token:
            return None
        headers = {
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        url = f"https://api.github.com/repos/{full_name}/check-runs"
        async with _http() as client:
            resp = await client.post(url, headers=headers, json=payload)
            resp.raise_for_status()
            return resp.json()


async def link_installation(full_name: str, org: str) -> dict[str, Any]:
    """Connect the App's installation on owner/repo to a QuantumPatch organization (id or slug), so that
    organization's scans of repositories in that installation may open pull requests."""
    from sqlalchemy import or_, select

    from app import db
    from app.db.session import _get_sessionmaker
    from app.models import Organization

    owner, _, repo = full_name.partition("/")
    if not owner or not repo:
        raise ValueError("give the repository as owner/repo")
    app = GitHubAppProvider()
    if not app.configured:
        raise GitHubAppError("GITHUB_APP_ID and GITHUB_APP_PRIVATE_KEY are not set")
    await db.init_db()
    _, maker = _get_sessionmaker()
    async with maker() as session:
        row = (await session.execute(select(Organization).where(or_(Organization.id == org, Organization.slug == org))))\
            .scalar_one_or_none()
    if row is None:
        raise ValueError(f"no organization with id or slug {org!r}")
    inst = await app.installation_for_repo(owner, repo)
    if inst is None:
        raise GitHubAppError(f"the App isn't installed on {full_name}")
    account = inst.get("account") or {}
    existing = await db.get_installation_by_github_id(int(inst["id"]))
    if existing and existing["org_id"] != row.id:
        raise GitHubAppError(f"installation {inst['id']} is already connected to another organization")
    return await db.upsert_vcs_installation(installation_id=int(inst["id"]),
                                            account_login=str(account.get("login") or owner),
                                            account_type=str(account.get("type") or "User"), org_id=row.id)



# --------------------------------------------------------------------------- connecting from the web app
#
# Who may connect an installation to an organization? Knowing an installation id proves nothing (GitHub
# puts it in a URL), and *access* to an installation isn't enough either: a read-only collaborator can see
# it, and connecting it would let their QuantumPatch organization write to those repositories through the
# App. So the person proves who they are on GitHub (the App's own sign-in, a user token used once), and
# must control the account the App is installed on: it is their own user account, or they are an owner
# (admin) of the GitHub organization.
#
# GITHUB_APP_CLIENT_ID / GITHUB_APP_CLIENT_SECRET   the App's own client id and secret (App settings page)
# GITHUB_APP_SLUG                                   optional; read from GitHub when unset
# App settings: Setup URL and Callback URL = {QP_PUBLIC_URL}/api/github/installations/callback;
# permission Organization > Members: read (to check organization ownership).

OAUTH_AUTHORIZE = "https://github.com/login/oauth/authorize"
OAUTH_TOKEN = "https://github.com/login/oauth/access_token"
_MAX_INSTALLATION_PAGES = 10


class InstallationNotAllowed(Exception):
    """The signed-in GitHub user may not connect this installation. `code` says why."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(detail)
        self.code = code
        self.detail = detail


def app_oauth_configured() -> bool:
    return bool(os.getenv("GITHUB_APP_CLIENT_ID", "").strip() and os.getenv("GITHUB_APP_CLIENT_SECRET", "").strip())


async def app_slug(provider: GitHubAppProvider | None = None) -> str:
    slug = os.getenv("GITHUB_APP_SLUG", "").strip()
    if slug:
        return slug
    provider = provider or GitHubAppProvider()
    try:
        headers = provider._app_headers()
    except (ValueError, jwt.PyJWTError) as exc:
        raise GitHubAppError(f"Can't sign as the GitHub App: {type(exc).__name__}") from exc
    async with _http() as client:
        resp = await client.get(f"{API}/app", headers=headers)
    if resp.status_code != 200 or not resp.json().get("slug"):
        raise GitHubAppError(f"GitHub refused the App's credentials (HTTP {resp.status_code})")
    return str(resp.json()["slug"])


def user_authorize_url(state: str, redirect_uri: str) -> str:
    from urllib.parse import urlencode

    query = urlencode({"client_id": os.environ["GITHUB_APP_CLIENT_ID"].strip(), "state": state,
                       "redirect_uri": redirect_uri, "allow_signup": "false"})
    return f"{OAUTH_AUTHORIZE}?{query}"


async def exchange_user_code(code: str, redirect_uri: str) -> str:
    """The user access token for a one-time code from the App's sign-in."""
    async with _http() as client:
        resp = await client.post(OAUTH_TOKEN, headers={"Accept": "application/json"}, data={
            "client_id": os.environ["GITHUB_APP_CLIENT_ID"].strip(),
            "client_secret": os.environ["GITHUB_APP_CLIENT_SECRET"].strip(),
            "code": code, "redirect_uri": redirect_uri})
    token = resp.json().get("access_token") if resp.status_code == 200 else None
    if not token:
        raise GitHubAppError("GitHub didn't accept the sign-in code")
    return str(token)


async def revoke_user_token(token: str) -> None:
    """Best effort: the token was only needed for the checks below."""
    client_id = os.getenv("GITHUB_APP_CLIENT_ID", "").strip()
    try:
        async with _http() as client:
            await client.request("DELETE", f"{API}/applications/{client_id}/token", json={"access_token": token},
                                 auth=(client_id, os.getenv("GITHUB_APP_CLIENT_SECRET", "").strip()),
                                 headers={"Accept": "application/vnd.github+json"})
    except httpx.HTTPError:
        pass


async def check_user_controls_installation(token: str, installation_id: int) -> dict[str, Any]:
    """The installation ({id, account: {login, type, id}}) if the token's user controls its account,
    else InstallationNotAllowed."""
    headers = {"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json",
               "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "QuantumPatch"}
    async with _http() as client:
        me = await client.get(f"{API}/user", headers=headers)
        if me.status_code != 200:
            raise GitHubAppError(f"GitHub refused the user token (HTTP {me.status_code})")
        user = me.json()
        found: dict[str, Any] | None = None
        for page in range(1, _MAX_INSTALLATION_PAGES + 1):
            resp = await client.get(f"{API}/user/installations", headers=headers,
                                    params={"per_page": 100, "page": page})
            if resp.status_code != 200:
                raise GitHubAppError(f"GitHub refused to list installations (HTTP {resp.status_code})")
            items = resp.json().get("installations") or []
            found = next((i for i in items if int(i.get("id", 0)) == installation_id), None)
            if found or len(items) < 100:
                break
        if found is None:
            raise InstallationNotAllowed("GITHUB_APP_NOT_YOURS",
                                         "Your GitHub account can't see that installation of the App.")
        account = found.get("account") or {}
        if str(account.get("type")) == "User":
            if int(account.get("id", -1)) != int(user.get("id", -2)):
                raise InstallationNotAllowed("GITHUB_APP_NOT_YOURS",
                                             f"The App is installed on {account.get('login')}'s account, not yours.")
            return found
        login = str(account.get("login") or "")
        membership = await client.get(f"{API}/user/memberships/orgs/{login}", headers=headers)
    if membership.status_code in (403, 404):
        raise InstallationNotAllowed(
            "GITHUB_APP_NOT_ADMIN",
            f"Only an owner of the GitHub organization {login} can connect it (or the App lacks the "
            "Organization > Members: read permission).")
    if membership.status_code != 200:
        raise GitHubAppError(f"GitHub refused the membership check (HTTP {membership.status_code})")
    data = membership.json()
    if data.get("state") != "active" or data.get("role") != "admin":
        raise InstallationNotAllowed("GITHUB_APP_NOT_ADMIN",
                                     f"Only an owner of the GitHub organization {login} can connect it.")
    return found
