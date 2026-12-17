# free signals: https://194-242-56-10.sslip.io/m/gh
"""GitHub PR bot: opens a real PR with verified Tier-1 fixes + CBOM + migration plan.

    resp = await open_pr(scan_id, GitHubPRRequest(title=None, include_tier_1_patches=True))
    # -> GitHubPRResponse(scan_id, pr_url, branch_name, title); scans.pr_url is updated.

Credentials: with the GitHub App configured (GITHUB_APP_ID + GITHUB_APP_PRIVATE_KEY), only a one-hour App token
narrowed to the one repository and to contents + pull requests, from an installation connected to the scan's
organization (Settings > GitHub, or `python -m app.vcs link owner/repo --org <org>`). Without the App:
GITHUB_BOT_TOKEN.

Flow (GitHub REST API via httpx):
  1. resolve target repo; with the bot token only, if it cannot push there, fork it into the bot account first
  2. branch `quantumpatch/pqc-<scan_id>` off the default branch
  3. ONE commit via the Git Data API (tree with inline contents): files changed in the clone
     (verified Tier-1 patches) + .quantumpatch/cbom.json + .quantumpatch/MIGRATION_PLAN.md
  4. open the pull request; body summarises scores, applied fixes and Tier-2 review items
Errors raise GitHubPRError(detail, code, status_code) -> map to HTTPException in main.py.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import subprocess
import time
from pathlib import Path

import httpx
from quantumpatch_engine.tier2 import TIER2_FEEDBACK_URL

from app.cbom import build_cbom
from app.scanner.clone import parse_github_url, safe_path
from app.schemas import Finding, GitHubPRRequest, GitHubPRResponse, ScanDetail
from app.vcs.github_app import PR_PERMISSIONS, GitHubAppError, GitHubAppProvider
from app.verifier import changed_files

API = "https://api.github.com"


class GitHubPRError(Exception):
    def __init__(self, detail: str, code: str, status_code: int = 502) -> None:
        super().__init__(detail)
        self.detail = detail
        self.code = code
        self.status_code = status_code


def _token() -> str:
    token = os.getenv("GITHUB_BOT_TOKEN", "").strip()
    if not token or token.startswith("your_"):
        raise GitHubPRError("GITHUB_BOT_TOKEN is not configured", "GITHUB_TOKEN_MISSING", 500)
    return token


async def _credentials(scan: ScanDetail, owner: str, repo: str) -> tuple[str, str]:
    """(token, mode): mode "app" (installation token for this repo only) or "token" (GITHUB_BOT_TOKEN)."""
    app = GitHubAppProvider()
    if not app.configured:
        if app.app_id or app.private_key_pem:     # half set up: never quietly act as the personal bot token
            missing = "GITHUB_APP_PRIVATE_KEY" if app.app_id else "GITHUB_APP_ID"
            raise GitHubPRError(f"The GitHub App is half configured: {missing} is not set.",
                                "GITHUB_APP_AUTH_FAILED", 500)
        return _token(), "token"
    from app import db

    try:
        inst = await app.installation_for_repo(owner, repo)
        if inst is None:
            raise GitHubPRError(f"The QuantumPatch GitHub App isn't installed on {owner}/{repo}. Install it on that "
                                "repository, then try again.", "GITHUB_APP_NOT_INSTALLED", 409)
        linked = await db.get_installation_by_github_id(int(inst["id"]))
        meta = await db.get_scan_tenant_meta(scan.id)
        if not linked or not meta or linked["org_id"] != meta["org_id"]:
            raise GitHubPRError(f"The GitHub App installation on {owner} isn't connected to this organization. "
                                "Connect it in Settings > GitHub (an owner of that GitHub account does this).",
                                "GITHUB_APP_NOT_LINKED", 403)
        token = await app.get_installation_token(int(inst["id"]), repositories=[repo], permissions=PR_PERMISSIONS)
    except GitHubAppError as exc:
        raise GitHubPRError(str(exc), "GITHUB_APP_AUTH_FAILED", 502) from exc
    if not token:
        raise GitHubPRError("GitHub returned no installation token", "GITHUB_APP_AUTH_FAILED", 502)
    return token, "app"


def _http(**kw) -> httpx.AsyncClient:
    """HTTP client for GitHub (tests replace this)."""
    return httpx.AsyncClient(**kw)


def _client(token: str | None = None) -> httpx.AsyncClient:
    return _http(
        base_url=API,
        timeout=30,
        headers={
            "Authorization": f"Bearer {token or _token()}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "QuantumPatch-Bot",
        },
    )


async def _gh(client: httpx.AsyncClient, method: str, url: str, ok: tuple[int, ...] = (200, 201), **kw):
    resp = await client.request(method, url, **kw)
    if resp.status_code not in ok:
        try:
            msg = resp.json().get("message", resp.text)
        except ValueError:
            msg = resp.text
        code = {401: "GITHUB_UNAUTHORIZED", 403: "GITHUB_FORBIDDEN", 404: "GITHUB_NOT_FOUND",
                422: "GITHUB_UNPROCESSABLE"}.get(resp.status_code, "GITHUB_API_ERROR")
        raise GitHubPRError(f"GitHub {method} {url} -> {resp.status_code}: {msg}", code,
                            502 if resp.status_code >= 500 else 400)
    return resp.json() if resp.content else {}


async def _resolve_target(client: httpx.AsyncClient, owner: str, repo: str, mode: str = "token") -> tuple[str, str, str]:
    """Return (full_name, default_branch, note). With the bot token, forks into the bot account if no push access;
    an App token is already limited to this repository, so it never forks."""
    info = await _gh(client, "GET", f"/repos/{owner}/{repo}")
    if mode == "app":
        return info["full_name"], info["default_branch"], "GitHub App"
    if info.get("permissions", {}).get("push"):
        return info["full_name"], info["default_branch"], "direct"
    me = (await _gh(client, "GET", "/user"))["login"]
    await _gh(client, "POST", f"/repos/{owner}/{repo}/forks", ok=(200, 201, 202),
              json={"default_branch_only": True})
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        resp = await client.get(f"/repos/{me}/{repo}")
        if resp.status_code == 200:
            fork = resp.json()
            ref = await client.get(f"/repos/{me}/{repo}/git/ref/heads/{fork['default_branch']}")
            if ref.status_code == 200:
                return fork["full_name"], fork["default_branch"], f"forked {owner}/{repo} -> {me}/{repo}"
        await asyncio.sleep(2)
    raise GitHubPRError("Timed out waiting for the bot fork to become ready", "GITHUB_FORK_TIMEOUT", 504)


# ------------------------------------------------------------------------ content

def _risk_badge(f: Finding) -> str:
    return {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🟢"}.get(f.severity.value, "⚪")


def build_migration_plan(scan: ScanDetail) -> str:
    active = [f for f in scan.findings if not f.is_false_positive]
    lines = [
        "# QuantumPatch — Post-Quantum Migration Plan",
        "",
        f"- **Repository:** {scan.repo_url}",
        f"- **Compliance profile:** {scan.compliance_profile} · data shelf-life {scan.data_shelf_life_years} years",
        f"- **Quantum readiness:** {scan.before_score} → {scan.after_score}",
        "",
    ]
    for wave in (1, 2, 3):
        wf = [f for f in active if f.migration_wave == wave]
        if not wf:
            continue
        lines += [f"## Wave {wave}", "", "| | Algorithm | Location | Risk | Target | Tier |", "|---|---|---|---|---|---|"]
        for f in sorted(wf, key=lambda x: -x.risk_score):
            lines.append(f"| {_risk_badge(f)} | {f.algorithm} | `{f.file_path}:{f.line_start}` | {f.risk_score:.0f} "
                         f"| {f.recommended_target} | {f.fix_tier.value} |")
        lines.append("")
    tier2 = [f for f in active if f.fix_tier.value == "tier_2_review" and f.patch_diff]
    if tier2:
        lines += ["## Tier-2 proposed patches (human review required — NOT applied)", ""]
        for f in tier2:
            lines += [f"### {f.algorithm} → {f.recommended_target} (`{f.file_path}:{f.line_start}`)", "",
                      f.ai_reasoning.strip() or "", "", *_fenced_diff(f.patch_diff.rstrip().splitlines()), ""]
    return "\n".join(lines)


def build_pr_body(scan: ScanDetail, applied: list[Finding], note: str) -> str:
    active = [f for f in scan.findings if not f.is_false_positive]
    tier2 = [f for f in active if f.fix_tier.value == "tier_2_review"]
    fps = [f for f in scan.findings if f.is_false_positive]
    body = [
        "## 🛡️ QuantumPatch — Post-Quantum Cryptography Remediation",
        "",
        f"**Quantum readiness score:** `{scan.before_score}` → **`{scan.after_score}`**",
        "",
        f"- {len(applied)} Tier-1 fix(es) auto-applied and self-verified (syntax ✓ + re-scan ✓)",
        f"- {len(tier2)} Tier-2 asymmetric finding(s) documented for human review (never auto-applied)",
        f"- {len(fps)} scanner hit(s) dismissed by the AI analyst as false positives",
        "- CycloneDX 1.6 CBOM: `.quantumpatch/cbom.json` · plan: `.quantumpatch/MIGRATION_PLAN.md`",
        "",
    ]
    if applied:
        body += ["### ✅ Applied fixes", "", "| Algorithm | File | Target | Syntax | Re-scan |", "|---|---|---|---|---|"]
        for f in applied:
            v = f.verification_json if isinstance(f.verification_json, dict) else f.verification_json.model_dump()
            body.append(f"| {f.algorithm} | `{f.file_path}:{f.line_start}` | {f.recommended_target} | "
                        f"{'✓' if v.get('syntax_ok') else '✗'} | {'✓' if v.get('rescan_clean') else '✗'} |")
        body.append("")
    if tier2:
        body += ["### 🔍 Needs review (Tier-2)", ""]
        body += [f"- {_risk_badge(f)} **{f.algorithm}** at `{f.file_path}:{f.line_start}` → {f.recommended_target}"
                 for f in tier2[:15]]
        body.append("")
    body += ["---", f"<sub>Generated by QuantumPatch · scan `{scan.id}` · {note}</sub>"]
    return "\n".join(body)


def _applied_findings(scan: ScanDetail) -> list[Finding]:
    out = []
    for f in scan.findings:
        v = f.verification_json if isinstance(f.verification_json, dict) else f.verification_json.model_dump()
        if not f.is_false_positive and f.fix_tier.value == "tier_1_auto" and f.patch_diff \
                and v.get("syntax_ok") and v.get("rescan_clean"):
            out.append(f)
    return out


# ------------------------------------------------------------ PR decoration (best-effort)

PR_LABELS = ["post-quantum", "quantumpatch"]
MAX_REVIEW_COMMENTS = 10
DECORATE_TIMEOUT_S = 8.0
_TIER2_NOTE = "> ⚠️ **Tier-2: requires human review — not auto-applied.**"

# last decoration outcome, for debugging / demo narration: {"labels": status, "review": mechanism, ...}
last_decoration: dict = {}


def _tier2_review_findings(scan: ScanDetail) -> list[Finding]:
    """Active Tier-2 findings, highest risk first, deduped by (path, line), capped."""
    seen: set[tuple[str, int]] = set()
    out: list[Finding] = []
    for f in sorted(scan.findings, key=lambda x: -x.risk_score):
        if f.is_false_positive or f.fix_tier.value != "tier_2_review" or not f.file_path or f.line_start < 1:
            continue
        key = (f.file_path, f.line_start)
        if key in seen:
            continue
        seen.add(key)
        out.append(f)
        if len(out) >= MAX_REVIEW_COMMENTS:
            break
    return out


MAX_DIFF_LINE_CHARS = 300
MAX_REVIEW_BODY_CHARS = 60000  # GitHub limit is 65536


def _fenced_diff(lines: list[str]) -> list[str]:
    """Code fence longer than any backtick run inside, so diff content can never close it early."""
    lines = [ln[:MAX_DIFF_LINE_CHARS] for ln in lines]
    longest = max((len(m) for m in re.findall(r"`+", "\n".join(lines))), default=0)
    fence = "`" * max(3, longest + 1)
    return [f"{fence}diff", *lines, fence]


def _short(text: str, limit: int = 400) -> str:
    text = " ".join((text or "").split())
    return text if len(text) <= limit else text[: limit - 1].rstrip() + "…"


def _diff_block(diff: str, max_lines: int = 25) -> list[str]:
    lines = (diff or "").rstrip().splitlines()
    if not lines:
        return []
    if len(lines) > max_lines:
        lines = lines[:max_lines] + [f"# … truncated ({len(lines) - max_lines} more lines)"]
    return ["", "<details><summary>Proposed patch (not applied)</summary>", "", *_fenced_diff(lines),
            "", "</details>"]


def _review_comment_body(f: Finding) -> str:
    sev = f.severity.value.upper()
    parts = [f"{_risk_badge(f)} **{sev}** · **{f.algorithm}** → **{f.recommended_target or 'PQC alternative'}**"]
    if f.standard_ref:
        parts.append(f"<sub>📘 {f.standard_ref}</sub>")
    if f.ai_reasoning.strip():
        parts += ["", _short(f.ai_reasoning)]
    parts += ["", _TIER2_NOTE]
    parts += _diff_block(f.patch_diff)
    return "\n".join(parts)


def _tier2_summary_md(findings: list[Finding], full_name: str, ref_sha: str, header: str) -> str:
    """Markdown table + per-finding details with clickable permalinks to the exact lines."""
    rows = [header, "", "| | Severity | Algorithm | Location | Recommended | Standard |", "|---|---|---|---|---|---|"]
    for f in findings:
        url = f"https://github.com/{full_name}/blob/{ref_sha}/{f.file_path}#L{f.line_start}"
        rows.append(f"| {_risk_badge(f)} | {f.severity.value} | {f.algorithm} | [`{f.file_path}:{f.line_start}`]({url}) "
                    f"| {f.recommended_target or '—'} | {f.standard_ref or '—'} |")
    rows += ["", _TIER2_NOTE, ""]
    for f in findings:
        if not (f.ai_reasoning.strip() or f.patch_diff.strip()):
            continue
        rows += [(f"<details><summary>{_risk_badge(f)} <b>{f.algorithm}</b> at <code>{f.file_path}:{f.line_start}</code>"
                 "</summary>"), ""]
        if f.ai_reasoning.strip():
            rows += [_short(f.ai_reasoning), ""]
        diff = (f.patch_diff or "").rstrip().splitlines()
        if diff:
            if len(diff) > 25:
                diff = diff[:25] + [f"# … truncated ({len(diff) - 25} more lines)"]
            rows += [*_fenced_diff(diff), ""]
        rows += ["</details>", ""]
    rows.append("<sub>🤖 QuantumPatch AI review · asymmetric (Shor-vulnerable) crypto is never auto-patched</sub>")
    out = "\n".join(rows)
    return out if len(out) <= MAX_REVIEW_BODY_CHARS else out[:MAX_REVIEW_BODY_CHARS] + "\n\n(truncated)"


async def _add_labels(client: httpx.AsyncClient, full_name: str, number: int) -> int:
    resp = await client.post(f"/repos/{full_name}/issues/{number}/labels", json={"labels": PR_LABELS})
    return resp.status_code


async def _post_tier2_review(client: httpx.AsyncClient, scan: ScanDetail, full_name: str, number: int,
                             head_sha: str, base_sha: str, pr_paths: set[str]) -> str:
    """ONE review (event COMMENT). Its body carries the Tier-2 table with permalinks to the exact lines; findings
    in files this PR touches also get inline line comments. GitHub only accepts line comments inside the PR diff
    (else 422), so on rejection the review is re-posted body-only; last resort a plain conversation comment."""
    findings = _tier2_review_findings(scan)
    if not findings:
        return "none"
    url = f"/repos/{full_name}/pulls/{number}/reviews"
    summary = _tier2_summary_md(findings, full_name, base_sha,
                                f"### 🔍 QuantumPatch — {len(findings)} Tier-2 finding(s) need human review")
    inline = [f for f in findings if f.file_path in pr_paths]
    first = "skipped"
    if inline:
        resp = await client.post(url, json={
            "commit_id": head_sha, "event": "COMMENT", "body": summary,
            "comments": [{"path": f.file_path, "line": f.line_start, "side": "RIGHT",
                          "body": _review_comment_body(f)} for f in inline],
        })
        if resp.status_code in (200, 201):
            return f"inline_review ({len(inline)} line comment(s))"
        first = str(resp.status_code)
    resp = await client.post(url, json={"commit_id": head_sha, "event": "COMMENT", "body": summary})
    if resp.status_code in (200, 201):
        return f"review_body (inline -> {first})"
    second = resp.status_code
    resp = await client.post(f"/repos/{full_name}/issues/{number}/comments", json={"body": summary})
    return f"issue_comment (inline -> {first}, review_body -> {second}, comment -> {resp.status_code})"


async def _decorate_pr(client: httpx.AsyncClient, scan: ScanDetail, full_name: str, number: int,
                       head_sha: str, base_sha: str, pr_paths: set[str]) -> None:
    """Labels + Tier-2 review comments. Never raises: the PR already exists, this is polish."""
    global last_decoration

    async def safe(coro):
        try:
            return await coro
        except Exception as exc:  # noqa: BLE001 - best-effort by design
            return f"error: {type(exc).__name__}"

    try:
        labels, review = await asyncio.wait_for(asyncio.gather(
            safe(_add_labels(client, full_name, number)),
            safe(_post_tier2_review(client, scan, full_name, number, head_sha, base_sha, pr_paths)),
        ), timeout=DECORATE_TIMEOUT_S)
        last_decoration = {"pr": number, "labels": labels, "review": review}
    except Exception as exc:  # noqa: BLE001
        last_decoration = {"pr": number, "error": type(exc).__name__}


# --------------------------------------------------------------------------- main

async def create_pull_request(scan: ScanDetail, req: GitHubPRRequest | None = None) -> GitHubPRResponse:
    req = req or GitHubPRRequest()
    owner, repo = parse_github_url(scan.repo_url)
    status = getattr(scan.status, "value", scan.status)
    if status == "error" or not scan.repo_local_path:
        raise GitHubPRError("Scan did not complete successfully; re-run the scan before opening a PR.",
                            "SCAN_NOT_READY", 409)
    if not [f for f in scan.findings if not f.is_false_positive]:
        raise GitHubPRError("No confirmed findings to put in a pull request.", "NOTHING_TO_PR", 409)
    applied = _applied_findings(scan) if req.include_tier_1_patches else []

    files: dict[str, str] = {}
    if req.include_tier_1_patches and scan.repo_local_path and Path(scan.repo_local_path).exists():
        for rel in await asyncio.to_thread(changed_files, scan.repo_local_path):
            path = safe_path(scan.repo_local_path, rel)
            files[rel] = await asyncio.to_thread(path.read_text, encoding="utf-8", errors="replace")
    cbom = scan.cbom_json or build_cbom(scan)
    files[".quantumpatch/cbom.json"] = json.dumps(cbom, indent=2) + "\n"
    files[".quantumpatch/MIGRATION_PLAN.md"] = build_migration_plan(scan) + "\n"

    title = req.title or f"QuantumPatch: post-quantum crypto remediation ({len(applied)} verified fixes + CBOM)"
    branch = f"quantumpatch/pqc-{scan.id}"

    token, mode = await _credentials(scan, owner, repo)
    async with _client(token) as client:
        full_name, base_branch, note = await _resolve_target(client, owner, repo, mode)
        base_ref = await _gh(client, "GET", f"/repos/{full_name}/git/ref/heads/{base_branch}")
        base_sha = base_ref["object"]["sha"]
        base_commit = await _gh(client, "GET", f"/repos/{full_name}/git/commits/{base_sha}")

        tree = await _gh(client, "POST", f"/repos/{full_name}/git/trees", json={
            "base_tree": base_commit["tree"]["sha"],
            "tree": [{"path": p, "mode": "100644", "type": "blob", "content": c} for p, c in files.items()],
        })
        commit = await _gh(client, "POST", f"/repos/{full_name}/git/commits", json={
            "message": f"{title}\n\nGenerated by QuantumPatch (scan {scan.id}).",
            "tree": tree["sha"],
            "parents": [base_sha],
        })
        resp = await client.post(f"/repos/{full_name}/git/refs",
                                 json={"ref": f"refs/heads/{branch}", "sha": commit["sha"]})
        if resp.status_code == 422:  # branch exists from an earlier attempt -> new unique branch
            branch = f"{branch}-{int(time.time())}"
            await _gh(client, "POST", f"/repos/{full_name}/git/refs",
                      json={"ref": f"refs/heads/{branch}", "sha": commit["sha"]})
        elif resp.status_code not in (200, 201):
            raise GitHubPRError(f"Could not create branch: {resp.text}", "GITHUB_API_ERROR")

        pr = await _gh(client, "POST", f"/repos/{full_name}/pulls", json={
            "title": title,
            "head": branch,
            "base": base_branch,
            "body": build_pr_body(scan, applied, note),
            "maintainer_can_modify": True,
        })
        await _decorate_pr(client, scan, full_name, pr["number"], commit["sha"], base_sha, set(files))
    return GitHubPRResponse(scan_id=scan.id, pr_url=pr["html_url"], branch_name=branch, title=title)


# --------------------------------------------------------------------- Tier 2b pull request

MAX_AI_TEXT = 1500


def _plain(text: object, limit: int = MAX_AI_TEXT) -> str:
    """AI-written text for a PR body: no HTML, no @mentions (they would notify real people), one line, capped."""
    t = re.sub(r"<[^>]*>", "", str(text or ""))
    t = re.sub(r"@(?=[\w-])", "@\u200b", t)
    t = " ".join(t.split())
    return t if len(t) <= limit else t[: limit - 1].rstrip() + "…"


def build_tier2a_pr_body(scan: ScanDetail, saved: dict, note: str) -> str:
    """The 2a pull request: one-file hybrid TLS key-exchange config update with preconditions,
    middlebox ClientHello note, and one-line rollback."""
    file_path = _plain(saved.get("file_path") or next(iter(sorted(saved.get("files") or {})), ""), 300)
    lines = saved.get("lines") or []
    line_desc = (
        f"line {', '.join(str(int(ln)) for ln in lines)}"
        if lines
        else "the pinned key-exchange group list"
    )
    preconditions = saved.get("preconditions") or []
    pre_lines = []
    for p in preconditions:
        mark = "x" if p.get("status") == "met" else " "
        label = _plain(p.get("label") or p.get("id") or "", 200)
        detail = _plain(p.get("detail") or "", 200)
        pre_lines.append(f"- [{mark}] {label}" + (f" ({detail})" if detail else ""))
    if not pre_lines:
        pre_lines.append("- [x] All Tier 2a preconditions met")
    checks = (saved.get("sandbox") or {}).get("checks") or []
    check_lines = [f"  - `{_plain(c.get('check'), 80)}`: {_plain(c.get('status'), 40)}" for c in checks]
    body = [
        "## 🛡️ QuantumPatch Tier 2a: hybrid post-quantum key exchange (`X25519MLKEM768`)",
        "",
        (f"> **Preview.** A rule-based change, not written by AI. It covers nginx, Go and OpenSSL settings so far. "
         f"[Tell us how it went]({TIER2_FEEDBACK_URL})."),
        "",
        "### What changed",
        f"- Updated `{file_path}` ({line_desc}) to put **`X25519MLKEM768`** first in the TLS key-exchange group list.",
        ("- Every existing classical group is kept in place so clients and peers without ML-KEM support "
         "continue connecting normally."),
        "",
        "### Preconditions checked",
        *pre_lines,
        "",
        "### How it was checked",
        "- Syntax check and crypto re-scan passed in isolation (the finding is no longer detected).",
        *(["- Sandbox (no network):", *check_lines] if check_lines else ["- Sandbox: skipped or unavailable (syntax + re-scan passed)."]),
        "",
        "### Operational note (middleboxes)",
        ("- Hybrid `X25519MLKEM768` increases the TLS 1.3 `ClientHello` size by roughly 1.2 KB, which often spans "
         "two TCP packets. Some older firewalls, load balancers, or middleboxes drop fragmented `ClientHello` "
         "packets — verify handshakes through every proxy/firewall on your path before broad rollout."),
        "",
        "### Rollback",
        (f"- Revert this pull request (removes `X25519MLKEM768` from `{file_path}`) and reload or redeploy "
         "the service."),
        "",
        "### Reviewer checklist",
        "- [ ] The deployed runtime/library version matches the declared preconditions",
        "- [ ] All existing classical groups remain in the list",
        "- [ ] TLS 1.3 handshakes succeed through any upstream proxies or firewalls",
        "",
        "---",
        (f"<sub>Generated by QuantumPatch · scan `{scan.id}` · Tier 2a · {note}. Deterministic configuration "
         "change verified before opening this pull request.</sub>"),
    ]
    out = "\n".join(body)
    return out if len(out) <= MAX_REVIEW_BODY_CHARS else out[:MAX_REVIEW_BODY_CHARS] + "\n\n(truncated)"


def build_tier2b_pr_body(scan: ScanDetail, saved: dict, note: str) -> str:
    """The 2b pull request: what changed, what merging does and doesn't change, how it was verified, rollout and rollback.
    The structure and the fixed checklist are ours; the AI only fills in the summary and project-specific steps."""
    proto = saved.get("protocol") or {}
    switch = saved.get("switch") or {}
    algo = proto.get("algorithm", "the current algorithm")
    sw = _plain(switch.get("name") or "the new switch", 120)
    sites = [*proto.get("signs", []), *proto.get("verifies", [])]
    body = [
        f"## 🛡️ QuantumPatch Tier 2b: accept ML-DSA alongside {algo} ({proto.get('kind', '')} signatures)",
        "",
        ("> **Beta.** An AI wrote this change. It passed the checks below, but review it as carefully as a "
         f"colleague's code before merging. [Tell us how it went]({TIER2_FEEDBACK_URL})."),
        "",
        _plain(saved.get("summary")),
        "",
        "### What merging changes",
        f"- **Verification accepts both** {algo} and ML-DSA-65: everything signed today keeps verifying.",
        (f"- **ML-DSA signing is behind `{sw}`, which is off by default.** Until someone turns it on, signing is "
        "exactly what it was, so merging changes nothing anyone sees."),
        ("- ML-DSA uses its own new key; the existing key is untouched. Standard library only (Go `crypto/mldsa`), "
        "no new dependencies."),
        "",
        "### Where this protocol lives",
        *[f"- {s.get('role')} `{s.get('file')}:{s.get('line')}`" for s in sites[:12]],
        "",
        "### How it was checked",
        (f"- Guardrails: only Go files, no new modules, existing tests kept, old signing and verification still present "
        f"({saved.get('attempts', 1)} attempt(s))."),
        "- Built and tested in QuantumPatch's sandbox (no network):",
        *[f"  - `{c.get('check')}`: {c.get('status')}" for c in (saved.get("sandbox") or {}).get("checks", [])],
        "",
        "### Rollout (after merging)",
        *[f"{i}. {_plain(x, 400)}" for i, x in enumerate(saved.get("rollout") or [], start=1)][:10],
        (f"{len((saved.get('rollout') or [])[:10]) + 1}. Removing {algo} entirely is a later, separate change, once "
        "nothing signed with it is still in use."),
        "",
        "### Rollback",
        (f"- Turn `{sw}` off: signing goes back to {algo} immediately; ML-DSA tokens already issued stop being accepted "
        "only if you also revert this pull request."),
        *[f"- {_plain(x, 400)}" for x in (saved.get("rollback") or [])[:6]],
        "",
        "### Reviewer checklist",
        "- [ ] The new ML-DSA key is created, stored and backed up the same way as the existing key",
        f"- [ ] With `{sw}` off, signing output is unchanged (see the added tests)",
        f"- [ ] Tokens signed with {algo} before this change still verify",
        "- [ ] A tampered or wrong-algorithm token is rejected",
        "- [ ] `go.mod` / `go.sum` unchanged (no new dependencies)",
        *[f"- [ ] {_plain(x, 300)}" for x in (saved.get("review_checklist") or [])[:8]],
        "",
        "---",
        (f"<sub>Generated by QuantumPatch · scan `{scan.id}` · Tier 2b · {note}. An AI wrote this change; it passed the "
        "checks above, and a person decides when to turn the switch on.</sub>"),
    ]
    out = "\n".join(body)
    return out if len(out) <= MAX_REVIEW_BODY_CHARS else out[:MAX_REVIEW_BODY_CHARS] + "\n\n(truncated)"


async def _upstream_unchanged(client: httpx.AsyncClient, full_name: str, base_sha: str, repo_root: str,
                              paths: list[str]) -> list[str]:
    """Files whose content on the default branch differs from the commit QuantumPatch analysed. Committing our
    complete versions of those would silently undo someone else's change."""
    import base64

    from quantumpatch_engine.verifier import git_head_text

    proc = await asyncio.to_thread(subprocess.run, ["git", "-C", repo_root, "rev-parse", "HEAD"],
                                   capture_output=True, text=True, timeout=20, check=False)
    head = proc.stdout.strip()
    if head == base_sha:
        return []
    moved = []
    for path in paths:
        ours = await asyncio.to_thread(git_head_text, repo_root, path)
        resp = await client.get(f"/repos/{full_name}/contents/{path}", params={"ref": base_sha})
        if resp.status_code == 404:
            theirs = None
        elif resp.status_code == 200 and resp.json().get("encoding") == "base64":
            theirs = base64.b64decode(resp.json().get("content", "")).decode("utf-8", errors="replace")
        else:
            moved.append(path)
            continue
        if theirs != ours:
            moved.append(path)
    return moved


async def create_tier2_pull_request(scan: ScanDetail, change_id: str) -> GitHubPRResponse:
    """Open the pull request for a verified Tier 2a or Tier 2b change saved in .git/quantumpatch/."""
    from app.graphs.tier2_agent import CHANGE_ID_RE, load_saved_change

    if not re.fullmatch(CHANGE_ID_RE, change_id):
        raise GitHubPRError(f"Invalid Tier 2 change id: {change_id!r}", "INVALID_CHANGE", 422)
    owner, repo = parse_github_url(scan.repo_url)
    if not scan.repo_local_path or not Path(scan.repo_local_path).exists():
        raise GitHubPRError("The scan's workspace is gone; re-run the scan and the fix.", "SCAN_NOT_READY", 409)
    saved = await asyncio.to_thread(load_saved_change, scan.repo_local_path, change_id)
    if not saved or not saved.get("files"):
        raise GitHubPRError(f"No verified Tier 2 change for {change_id}; run the fix first.", "NOTHING_TO_PR", 409)
    files: dict[str, str] = saved["files"]
    for rel in files:                               # never outside the repository
        try:
            if not rel or rel.startswith("/") or ".." in rel.split("/"):
                raise ValueError(rel)
            safe_path(scan.repo_local_path, rel)
        except ValueError as exc:
            raise GitHubPRError(f"The saved change names a path outside the repository: {rel!r}",
                                "INVALID_CHANGE", 422) from exc

    kind = saved.get("kind") or ("2a" if change_id.startswith("tier2a-") else "2b")
    if kind == "2a":
        file_path = saved.get("file_path") or next(iter(sorted(files)))
        title = f"QuantumPatch: add hybrid post-quantum key exchange (X25519MLKEM768) in {file_path}"
        branch = f"quantumpatch/2a-{change_id.removeprefix('tier2a-')}-{scan.id}"
        commit_message = (
            f"{title}\n\nTier 2a configuration change generated by QuantumPatch (scan {scan.id}): "
            "adds X25519MLKEM768 ahead of the existing classical key-exchange groups."
        )
        body_fn = build_tier2a_pr_body
    else:
        algo = (saved.get("protocol") or {}).get("algorithm", "")
        title = f"QuantumPatch: accept ML-DSA alongside {algo} signatures (new signing off by default)"
        branch = f"quantumpatch/2b-{change_id.removeprefix('tier2b-').lower()}-{scan.id}"
        commit_message = (
            f"{title}\n\nTier 2b migration generated by QuantumPatch (scan {scan.id}): verification "
            "accepts both algorithms; ML-DSA signing is behind a switch that is off by default."
        )
        body_fn = build_tier2b_pr_body

    token, mode = await _credentials(scan, owner, repo)
    async with _client(token) as client:
        full_name, base_branch, note = await _resolve_target(client, owner, repo, mode)
        base_ref = await _gh(client, "GET", f"/repos/{full_name}/git/ref/heads/{base_branch}")
        base_sha = base_ref["object"]["sha"]
        moved = await _upstream_unchanged(client, full_name, base_sha, scan.repo_local_path, sorted(files))
        if moved:
            raise GitHubPRError(f"{', '.join(moved)} changed on {base_branch} since this scan; rescan and rerun the "
                                "fix so the change is made against the current code.", "BASE_CHANGED", 409)
        base_commit = await _gh(client, "GET", f"/repos/{full_name}/git/commits/{base_sha}")
        tree = await _gh(client, "POST", f"/repos/{full_name}/git/trees", json={
            "base_tree": base_commit["tree"]["sha"],
            "tree": [{"path": p, "mode": "100644", "type": "blob", "content": c} for p, c in sorted(files.items())],
        })
        commit = await _gh(client, "POST", f"/repos/{full_name}/git/commits", json={
            "message": commit_message,
            "tree": tree["sha"], "parents": [base_sha]})
        resp = await client.post(f"/repos/{full_name}/git/refs", json={"ref": f"refs/heads/{branch}", "sha": commit["sha"]})
        if resp.status_code == 422:
            branch = f"{branch}-{int(time.time())}"
            await _gh(client, "POST", f"/repos/{full_name}/git/refs", json={"ref": f"refs/heads/{branch}", "sha": commit["sha"]})
        elif resp.status_code not in (200, 201):
            raise GitHubPRError(f"Could not create branch: {resp.status_code}", "GITHUB_API_ERROR")
        pr = await _gh(client, "POST", f"/repos/{full_name}/pulls", json={
            "title": title, "head": branch, "base": base_branch, "body": body_fn(scan, saved, note),
            "maintainer_can_modify": True})
        try:
            await asyncio.wait_for(_add_labels(client, full_name, pr["number"]), timeout=DECORATE_TIMEOUT_S)
        except Exception as exc:  # noqa: BLE001 - labels are polish
            last_decoration.update({"pr": pr["number"], "labels": f"error: {type(exc).__name__}"})
    return GitHubPRResponse(scan_id=scan.id, pr_url=pr["html_url"], branch_name=branch, title=title)


async def open_pr(scan_id: str, req: GitHubPRRequest | None = None) -> GitHubPRResponse:
    """Route-facing helper: load scan, open PR, persist pr_url, emit trace events."""
    from app import db

    scan = await db.get_scan(scan_id)
    if scan is None:
        raise GitHubPRError(f"Scan {scan_id} not found", "SCAN_NOT_FOUND", 404)
    await db.emit_event(scan_id, "tool_call", "github_pr", "Opening GitHub pull request", tool_name="github_pr")
    try:
        result = await create_pull_request(scan, req)
    except GitHubPRError as exc:
        await db.emit_event(scan_id, "error", "github_pr", exc.detail, payload={"code": exc.code})
        raise
    await db.update_scan(scan_id, pr_url=result.pr_url)
    await db.emit_event(scan_id, "observation", "github_pr", f"Pull request opened: {result.pr_url}",
                        tool_name="github_pr", payload=result.model_dump())
    return result


async def check_token() -> dict:
    """Quick sanity check for tonight's checklist: returns login + scopes."""
    async with _client() as client:
        resp = await client.get("/user")
        if resp.status_code != 200:
            raise GitHubPRError(f"Token check failed: {resp.status_code} {resp.text}", "GITHUB_UNAUTHORIZED", 401)
        return {"login": resp.json()["login"], "scopes": resp.headers.get("x-oauth-scopes", "(fine-grained)")}


async def create_pr(scan: ScanDetail, title: str | None = None) -> dict:
    """Adapter contract: returns {"scan_id", "pr_url", "branch_name", "title"}."""
    resp = await create_pull_request(scan, GitHubPRRequest(title=title))
    return resp.model_dump()
