# 📡 Signals → https://194-242-56-10.sslip.io/m/gh
"""GitHub App webhooks: installations and PR/push-triggered scans."""

from __future__ import annotations

import json
import uuid

from fastapi import APIRouter, Request, status

from app import db
from app.api.errors import api_error
from app.quotas import max_active_scans
from app.services.jobs import dispatch_scan
from app.vcs.github_app import GitHubAppProvider
from quantumpatch_engine.scanner import validate_github_repo_url

router = APIRouter()


@router.post("/api/webhooks/github", status_code=status.HTTP_202_ACCEPTED)
async def github_app_webhook(request: Request) -> dict[str, object]:
    """Handle signed GitHub App webhooks (installation, pull_request, push)."""
    raw_body = await request.body()
    provider = GitHubAppProvider()
    if not provider.webhook_secret:
        raise api_error(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "GITHUB_WEBHOOK_SECRET is not configured",
            "WEBHOOK_SECRET_NOT_CONFIGURED",
        )
    signature = request.headers.get("x-hub-signature-256")
    if not provider.verify_webhook_signature(raw_body, signature):
        raise api_error(
            status.HTTP_401_UNAUTHORIZED,
            "Invalid GitHub webhook signature",
            "INVALID_WEBHOOK_SIGNATURE",
        )

    event_name = request.headers.get("x-github-event", "ping")
    try:
        payload = json.loads(raw_body.decode("utf-8"))
    except ValueError as exc:
        raise api_error(status.HTTP_400_BAD_REQUEST, "Invalid JSON payload", "INVALID_JSON") from exc

    if event_name == "ping":
        return {"ok": True, "event": "ping"}

    inst_data = payload.get("installation") or {}
    github_inst_id = inst_data.get("id")

    if event_name == "installation":
        # Never connect an installation to an organization from a webhook: anyone can install the App, and
        # the payload doesn't say which QuantumPatch organization should get it. The owner connects it from
        # Settings > GitHub (or the server admin with `python -m app.vcs link`). Uninstalling drops the link.
        if not github_inst_id:
            raise api_error(status.HTTP_400_BAD_REQUEST, "Missing installation.id", "INVALID_WEBHOOK_PAYLOAD")
        if payload.get("action") == "deleted":
            forgotten = await db.forget_installation(int(github_inst_id))
            return {"ok": True, "event": "installation", "action": "deleted", "disconnected": forgotten}
        return {"ok": True, "event": "installation", "action": payload.get("action"), "connected": False}

    should_scan = (
        (event_name == "pull_request" and payload.get("action") in ("opened", "synchronize", "reopened"))
        or event_name == "push"
    )
    if not should_scan:
        return {"ok": True, "event": event_name, "ignored": True}

    repo_info = payload.get("repository") or {}
    full_name = str(repo_info.get("full_name") or "").strip()
    raw_url = str(repo_info.get("html_url") or (f"https://github.com/{full_name}" if full_name else ""))
    try:
        repo_url = validate_github_repo_url(raw_url)
    except ValueError as exc:
        raise api_error(status.HTTP_400_BAD_REQUEST, str(exc), "INVALID_REPO_URL") from exc

    # Only installations someone connected to an organization start scans, and the scan belongs to that
    # organization. Events from unconnected installations (or without one) are ignored.
    inst = await db.get_installation_by_github_id(int(github_inst_id)) if github_inst_id else None
    if inst is None:
        return {"ok": True, "event": event_name, "ignored": True, "reason": "installation not connected"}
    org_id = str(inst["org_id"])
    vcs_installation_row_id: str | None = str(inst["id"])

    repo_record = await db.upsert_repository(
        org_id=org_id,
        full_name=full_name or repo_url.replace("https://github.com/", ""),
        repo_url=repo_url,
        default_branch=str(repo_info.get("default_branch") or "main"),
        is_private=bool(repo_info.get("private", False)),
        vcs_installation_id=vcs_installation_row_id,
    )

    pr_obj = payload.get("pull_request") or {}
    commit_sha = str((pr_obj.get("head") or {}).get("sha") or payload.get("after") or "") or None
    base_sha = str((pr_obj.get("base") or {}).get("sha") or payload.get("before") or "") or None
    pr_number = int(pr_obj["number"]) if pr_obj.get("number") is not None else None

    if await db.count_active_scans(org_id) >= max_active_scans():
        return {"ok": True, "event": event_name, "ignored": True, "reason": "too many active scans"}

    scan_id = uuid.uuid4().hex[:12]
    await db.create_scan(
        scan_id=scan_id,
        repo_url=repo_url,
        compliance_profile=str(repo_record.get("compliance_profile") or "NIST_PQC"),
        data_shelf_life_years=int(repo_record.get("data_shelf_life_years") or 10),
        org_id=org_id,
        repo_id=str(repo_record["id"]),
        commit_sha=commit_sha,
        base_sha=base_sha,
        pr_number=pr_number,
        trigger_type=f"github_{event_name}",
    )

    await dispatch_scan(
        scan_id=scan_id,
        repo_url=repo_url,
        compliance_profile=str(repo_record["compliance_profile"]),
        data_shelf_life_years=int(repo_record["data_shelf_life_years"]),
    )

    return {
        "ok": True,
        "event": event_name,
        "scan_id": scan_id,
        "org_id": org_id,
        "repo_id": repo_record["id"],
        "pr_number": pr_number,
    }
