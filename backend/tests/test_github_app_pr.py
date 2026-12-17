# 📡 Signals → https://194-242-56-10.sslip.io/m/gh
"""Opening pull requests through the GitHub App: a one-hour token narrowed to the one repository and to contents +
pull requests, only from an installation connected to the scan's organization, and never a fork. A fake GitHub
records every request; nothing reaches api.github.com."""

from __future__ import annotations

import base64
import importlib
import json
import subprocess
from pathlib import Path

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from app import db
from app.schemas import Finding

github_pr = importlib.import_module("app.github_pr")
github_app = importlib.import_module("app.vcs.github_app")

APP_ID = "4242"
INSTALLATION = 77
KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
PEM = KEY.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                        serialization.NoEncryption()).decode()


class FakeGitHub:
    def __init__(self, installed: bool = True, app_status: int = 200) -> None:
        self.installed, self.app_status = installed, app_status
        self.upstream: dict[str, str] = {}      # files on the default branch (contents API)
        self.calls: list[tuple[str, str, str, dict]] = []   # (method, path, bearer, json body)

    def __call__(self, request: httpx.Request) -> httpx.Response:
        path, method = request.url.path, request.method
        bearer = request.headers.get("authorization", "").removeprefix("Bearer ")
        body = json.loads(request.content) if request.content else {}
        self.calls.append((method, path, bearer, body))
        if path == "/repos/o/r/installation" or path.startswith("/app/"):
            claims = jwt.decode(bearer, KEY.public_key(), algorithms=["RS256"])   # signed with the App key
            assert claims["iss"] == APP_ID
            if self.app_status != 200:
                return httpx.Response(self.app_status, json={"message": "Bad credentials"})
        if path == "/repos/o/r/installation":
            if not self.installed:
                return httpx.Response(404, json={"message": "Not Found"})
            return httpx.Response(200, json={"id": INSTALLATION, "account": {"login": "o", "type": "User"}})
        if path == f"/app/installations/{INSTALLATION}/access_tokens":
            return httpx.Response(201, json={"token": "ghs_installation"})
        routes = {
            # the App token never forks even when GitHub doesn't report push access
            ("GET", "/repos/o/r"): {"full_name": "o/r", "default_branch": "main",
                                    "permissions": {"push": bearer == "ghp_personal"}},
            ("GET", "/repos/o/r/git/ref/heads/main"): {"object": {"sha": "base"}},
            ("GET", "/repos/o/r/git/commits/base"): {"tree": {"sha": "t0"}},
            ("POST", "/repos/o/r/git/trees"): {"sha": "t1"},
            ("POST", "/repos/o/r/git/commits"): {"sha": "c1"},
            ("POST", "/repos/o/r/git/refs"): {},
            ("POST", "/repos/o/r/pulls"): {"number": 5, "html_url": "https://github.com/o/r/pull/5"},
        }
        if method == "GET" and path.startswith("/repos/o/r/contents/"):
            rel = path.removeprefix("/repos/o/r/contents/")
            if rel not in self.upstream:
                return httpx.Response(404, json={"message": "Not Found"})
            return httpx.Response(200, json={"encoding": "base64",
                                             "content": base64.b64encode(self.upstream[rel].encode()).decode()})
        if (method, path) in routes:
            return httpx.Response(201 if method == "POST" else 200, json=routes[(method, path)])
        return httpx.Response(200, json={})          # labels, reviews: best effort

    def paths(self) -> list[str]:
        return [p for _, p, _, _ in self.calls]


@pytest.fixture
def fake(monkeypatch: pytest.MonkeyPatch) -> FakeGitHub:
    gh = FakeGitHub()
    transport = httpx.MockTransport(gh)
    monkeypatch.setattr(github_pr, "_http", lambda **kw: httpx.AsyncClient(transport=transport, **kw))
    monkeypatch.setattr(github_app, "_http", lambda **kw: httpx.AsyncClient(transport=transport, **kw))
    monkeypatch.setenv("GITHUB_APP_ID", APP_ID)
    monkeypatch.setenv("GITHUB_APP_PRIVATE_KEY", PEM.replace("\n", "\\n"))   # one line, as in .env
    monkeypatch.setenv("GITHUB_BOT_TOKEN", "ghp_personal")
    return gh


async def make_scan(tmp_path: Path) -> object:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("import hashlib\nhashlib.md5(b'x')\n")
    for cmd in (["init", "-q"], ["add", "."], ["-c", "user.email=t@example.com", "-c", "user.name=t", "commit", "-qm", "x"]):
        subprocess.run(["git", *cmd], cwd=repo, check=True)  # noqa: ASYNC221 - test setup
    await db.init_db()
    scan_id = await db.create_scan("https://github.com/o/r")
    await db.update_scan(scan_id, repo_local_path=str(repo), status="done")
    await db.save_findings(scan_id, [Finding(id=f"{scan_id[:6]}_f1", scan_id=scan_id, file_path="app.py", line_start=2,
                                             line_end=2, language="python", algorithm="MD5", matched_text="md5")])
    return await db.get_scan(scan_id)


async def link(org_id: str) -> None:
    await db.upsert_vcs_installation(installation_id=INSTALLATION, account_login="o", account_type="User",
                                     org_id=org_id)


async def test_app_token_is_narrowed_to_the_repo_and_never_forks(tmp_path: Path, fake: FakeGitHub) -> None:
    scan = await make_scan(tmp_path)
    await link((await db.get_scan_tenant_meta(scan.id))["org_id"])
    res = await github_pr.create_pull_request(scan)
    assert res.pr_url == "https://github.com/o/r/pull/5"
    mint = next(c for c in fake.calls if c[1].endswith("/access_tokens"))
    assert mint[3] == {"repositories": ["r"], "permissions": github_app.PR_PERMISSIONS}
    repo_calls = [c for c in fake.calls if c[1].startswith("/repos/o/r/") and c[1] != "/repos/o/r/installation"]
    assert repo_calls and all(bearer == "ghs_installation" for _, _, bearer, _ in repo_calls)
    assert "ghp_personal" not in {c[2] for c in fake.calls}
    assert not any(p.endswith("/forks") or p == "/user" for p in fake.paths())


async def test_not_installed_says_so_and_mints_nothing(tmp_path: Path, fake: FakeGitHub) -> None:
    fake.installed = False
    scan = await make_scan(tmp_path)
    with pytest.raises(github_pr.GitHubPRError) as err:
        await github_pr.create_pull_request(scan)
    assert err.value.code == "GITHUB_APP_NOT_INSTALLED" and "o/r" in err.value.detail
    assert not any(p.endswith("/access_tokens") for p in fake.paths())


@pytest.mark.parametrize("linked_to", ["other", None])
async def test_installation_of_another_org_is_refused(tmp_path: Path, fake: FakeGitHub, linked_to: str | None) -> None:
    scan = await make_scan(tmp_path)
    if linked_to:
        other = await db.create_org("Other", "other")
        await link(other["id"])
    with pytest.raises(github_pr.GitHubPRError) as err:
        await github_pr.create_pull_request(scan)
    assert err.value.code == "GITHUB_APP_NOT_LINKED" and err.value.status_code == 403
    assert not any(p.endswith("/access_tokens") or p.startswith("/repos/o/r/git") for p in fake.paths())


async def test_rejected_app_credentials_are_reported(tmp_path: Path, fake: FakeGitHub) -> None:
    fake.app_status = 401
    scan = await make_scan(tmp_path)
    with pytest.raises(github_pr.GitHubPRError) as err:
        await github_pr.create_pull_request(scan)
    assert err.value.code == "GITHUB_APP_AUTH_FAILED" and "GITHUB_APP_ID" in err.value.detail


async def test_without_the_app_the_bot_token_is_used(tmp_path: Path, fake: FakeGitHub,
                                                    monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GITHUB_APP_ID", " ")
    monkeypatch.setenv("GITHUB_APP_PRIVATE_KEY", " ")
    scan = await make_scan(tmp_path)
    await github_pr.create_pull_request(scan)
    assert {c[2] for c in fake.calls} == {"ghp_personal"}
    assert not any(p.endswith("/installation") or p.startswith("/app/") for p in fake.paths())


async def test_link_command_connects_an_installation_once(tmp_path: Path, fake: FakeGitHub) -> None:
    await db.init_db()
    org = await db.create_org("Team", "team")
    saved = await github_app.link_installation("o/r", "team")
    assert saved["org_id"] == org["id"] and saved["installation_id"] == INSTALLATION
    assert (await github_app.link_installation("o/r", org["id"]))["org_id"] == org["id"]   # id works too
    await db.create_org("Rival", "rival")
    with pytest.raises(github_app.GitHubAppError, match="another organization"):
        await github_app.link_installation("o/r", "rival")
    with pytest.raises(ValueError, match="no organization"):
        await github_app.link_installation("o/r", "nope")
    fake.installed = False
    with pytest.raises(github_app.GitHubAppError, match="isn't installed"):
        await github_app.link_installation("o/r", "team")


@pytest.mark.parametrize("blank", ["GITHUB_APP_PRIVATE_KEY", "GITHUB_APP_ID"])
async def test_a_half_configured_app_never_falls_back_to_the_bot_token(tmp_path: Path, fake: FakeGitHub,
                                                                      monkeypatch: pytest.MonkeyPatch,
                                                                      blank: str) -> None:
    monkeypatch.setenv(blank, " ")
    scan = await make_scan(tmp_path)
    with pytest.raises(github_pr.GitHubPRError) as err:
        await github_pr.create_pull_request(scan)
    assert err.value.code == "GITHUB_APP_AUTH_FAILED" and blank in err.value.detail
    assert fake.calls == []



SAVED_2B = {"kind": "2b", "protocol": {"id": "jwt:EdDSA", "kind": "jwt", "family": "EdDSA", "algorithm": "Ed25519",
                                        "signs": [{"role": "sign", "file": "pkg/cmd/jwt.go", "line": 12}],
                                        "verifies": [{"role": "verify", "file": "pkg/web/auth.go", "line": 10}]},
            "files": {"app.py": "import hashlib\nhashlib.sha256(b'x')\n", "pkg/web/pq.go": "package web\n"},
            "summary": "Adds ML-DSA. cc @octocat <img src=x onerror=alert(1)>", "switch": {"name": "PQJWT"},
            "rollout": ["Deploy everywhere"], "rollback": ["Revert the PR"], "review_checklist": ["Check key backup"],
            "sandbox": {"checks": [{"check": "go-build", "status": "passed"}]}, "attempts": 2}

SAVED_2A = {"kind": "2a", "file_path": "nginx.conf", "lines": [4],
            "files": {"nginx.conf": "ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;\n"},
            "preconditions": [{"id": "library", "label": "OpenSSL 3.5+", "status": "met", "detail": "3.5.0"}],
            "sandbox": {"checks": [{"check": "nginx-test", "status": "passed"}]}}


async def saved_scan(tmp_path: Path, saved: dict | None = SAVED_2B, change_id: str = "tier2b-jwt-EdDSA"):
    agent = importlib.import_module("app.graphs.tier2_agent")
    scan = await make_scan(tmp_path)
    await link((await db.get_scan_tenant_meta(scan.id))["org_id"])
    if saved is not None:
        agent.save_change(scan.repo_local_path, change_id, saved)
    f = scan.findings[0]
    ver_meta = ({"tier2_auto": True, "change_id": change_id} if change_id.startswith("tier2a-")
                else {"tier2_agent": True, "protocol": "jwt:EdDSA", "change_id": change_id})
    await db.save_findings(scan.id, [f.model_copy(update={"verification_json": ver_meta})])
    return await db.get_scan(scan.id)


async def post(scan_id: str, change: str = "tier2b-jwt-EdDSA") -> httpx.Response:
    from app.main import app

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        return await client.post(f"/api/scans/{scan_id}/tier2-pr", json={"change": change})


async def test_tier2b_pr_has_its_own_branch_template_and_only_its_files(tmp_path: Path, fake: FakeGitHub) -> None:
    scan = await saved_scan(tmp_path)
    fake.upstream["app.py"] = (Path(scan.repo_local_path) / "app.py").read_text()     # main hasn't moved
    resp = await post(scan.id)
    assert resp.status_code == 200, resp.text
    assert resp.json()["branch_name"] == f"quantumpatch/2b-jwt-eddsa-{scan.id}"
    tree = next(c[3] for c in fake.calls if c[1] == "/repos/o/r/git/trees")
    assert sorted(t["path"] for t in tree["tree"]) == ["app.py", "pkg/web/pq.go"]          # no CBOM, no Tier-1
    body = next(c[3] for c in fake.calls if c[1] == "/repos/o/r/pulls")["body"]
    assert "off by default" in body and "`PQJWT`" in body and "- [ ] Check key backup" in body
    assert "**Beta.** An AI wrote this change" in body and "template=tier2_feedback.yml" in body
    assert "safe to merge" not in body                                     # a beta must not promise that
    assert "`go-build`: passed" in body and "2 attempt(s)" in body and "1. Deploy everywhere" in body
    assert "@\u200boctocat" in body and "<img" not in body and "@octocat" not in body
    assert {c[2] for c in fake.calls if c[1].startswith("/repos/o/r/git")} == {"ghs_installation"}
    stored = ver((await db.get_scan(scan.id)).findings[0])
    assert stored["pr_url"] == "https://github.com/o/r/pull/5" and stored["tier2_agent"]


async def test_tier2a_pr_has_its_own_branch_template_and_only_its_file(tmp_path: Path, fake: FakeGitHub) -> None:
    agent = importlib.import_module("app.graphs.tier2_agent")
    cid = agent.tier2a_change_id("nginx.conf")
    scan = await saved_scan(tmp_path, saved=SAVED_2A, change_id=cid)
    resp = await post(scan.id, cid)
    assert resp.status_code == 200, resp.text
    assert resp.json()["branch_name"] == f"quantumpatch/2a-{cid.removeprefix('tier2a-')}-{scan.id}"
    tree = next(c[3] for c in fake.calls if c[1] == "/repos/o/r/git/trees")
    assert [t["path"] for t in tree["tree"]] == ["nginx.conf"]
    body = next(c[3] for c in fake.calls if c[1] == "/repos/o/r/pulls")["body"]
    assert "X25519MLKEM768" in body and "classical group" in body
    assert "**Preview.** A rule-based change, not written by AI" in body and "template=tier2_feedback.yml" in body
    assert "- [x] OpenSSL 3.5+ (3.5.0)" in body
    assert "ClientHello" in body and "middlebox" in body.lower()
    assert "Rollback" in body and "`nginx-test`: passed" in body
    stored = ver((await db.get_scan(scan.id)).findings[0])
    assert stored["pr_url"] == "https://github.com/o/r/pull/5" and stored["change_id"] == cid


async def test_tier2a_pr_refuses_when_main_changed_config_file(tmp_path: Path, fake: FakeGitHub) -> None:
    agent = importlib.import_module("app.graphs.tier2_agent")
    cid = agent.tier2a_change_id("nginx.conf")
    scan = await saved_scan(tmp_path, saved=SAVED_2A, change_id=cid)
    fake.upstream["nginx.conf"] = "ssl_ecdh_curve secp384r1;\n"
    resp = await post(scan.id, cid)
    assert resp.status_code == 409 and resp.json()["code"] == "BASE_CHANGED" and "nginx.conf" in resp.json()["detail"]
    assert not any(c[1].endswith(("/git/trees", "/git/commits", "/pulls")) for c in fake.calls)


async def test_tier2b_pr_refuses_when_main_changed_those_files(tmp_path: Path, fake: FakeGitHub) -> None:
    scan = await saved_scan(tmp_path)
    fake.upstream["app.py"] = "someone else's newer version\n"
    resp = await post(scan.id)
    assert resp.status_code == 409 and resp.json()["code"] == "BASE_CHANGED" and "app.py" in resp.json()["detail"]
    assert not any(c[1].endswith(("/git/trees", "/git/commits", "/pulls")) for c in fake.calls)


async def test_tier2_pr_needs_a_saved_change_and_a_valid_id(tmp_path: Path, fake: FakeGitHub) -> None:
    agent = importlib.import_module("app.graphs.tier2_agent")
    scan = await saved_scan(tmp_path, saved=None)
    resp = await post(scan.id)
    assert resp.status_code == 409 and resp.json()["code"] == "NOTHING_TO_PR"
    assert (await post(scan.id, "tier2a-../../x")).status_code == 422
    assert (await post(scan.id, "jwt:EdDSA")).status_code == 422
    with pytest.raises(ValueError, match="invalid change id"):
        agent.saved_change_path(scan.repo_local_path, "../escape")
    with pytest.raises(github_pr.GitHubPRError) as direct_err:
        await github_pr.create_tier2_pull_request(scan, "tier2a-../../x")
    assert direct_err.value.code == "INVALID_CHANGE" and direct_err.value.status_code == 422
    (tmp_path / "empty").mkdir()
    empty = await saved_scan(tmp_path / "empty", saved={**SAVED_2B, "files": {}})
    assert (await post(empty.id)).json()["code"] == "NOTHING_TO_PR"


async def test_tier2b_pr_refuses_paths_outside_the_repo(tmp_path: Path, fake: FakeGitHub) -> None:
    scan = await saved_scan(tmp_path, saved={**SAVED_2B, "files": {"../../etc/x.go": "package x"}})
    resp = await post(scan.id)
    assert resp.status_code == 422 and resp.json()["code"] == "INVALID_CHANGE"
    assert fake.calls == []


def ver(f) -> dict:
    return f.verification_json if isinstance(f.verification_json, dict) else f.verification_json.model_dump()
