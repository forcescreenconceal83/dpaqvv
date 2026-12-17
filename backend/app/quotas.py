"""Plan limits and organization quota enforcement for QuantumPatch SaaS."""

from __future__ import annotations

import os
from typing import Any

from fastapi import HTTPException, status

from app.db import (
    count_active_scans,
    count_org_repositories,
    ensure_default_org,
    get_org,
    list_repositories,
)

PLAN_LIMITS: dict[str, dict[str, Any]] = {
    "free": {
        "name": "Free",
        "max_repos": 2,
        "monthly_llm_budget_usd": 5.0,
        "private_repos": False,
        "api_keys_limit": 2,
        "tls_endpoints_limit": 3,
        "features": [
            "Up to 2 public repositories",
            "$5/mo AI triage & remediation budget",
            "CycloneDX 1.6 CBOM & SARIF 2.1.0",
            "Wave 1-3 migration plan",
        ],
    },
    "pro": {
        "name": "Pro",
        "max_repos": 15,
        "monthly_llm_budget_usd": 50.0,
        "private_repos": True,
        "api_keys_limit": 10,
        "tls_endpoints_limit": 20,
        "features": [
            "Up to 15 private & public repositories",
            "$50/mo AI triage & remediation budget",
            "GitHub App PR checks & auto-PRs",
            "Interactive AI Patch Refiner",
        ],
    },
    "team": {
        "name": "Team",
        "max_repos": 50,
        "monthly_llm_budget_usd": 200.0,
        "private_repos": True,
        "api_keys_limit": 50,
        "tls_endpoints_limit": 100,
        "features": [
            "Up to 50 private & public repositories",
            "$200/mo AI triage & remediation budget",
            "RBAC API keys & risk-acceptance suppressions",
            "Dedicated worker pool & TLS monitoring",
        ],
    },
    "enterprise": {
        "name": "Enterprise",
        "max_repos": 10000,
        "monthly_llm_budget_usd": 2500.0,
        "private_repos": True,
        "api_keys_limit": 500,
        "tls_endpoints_limit": 1000,
        "features": [
            "Unlimited repositories",
            "$2,500/mo AI triage & remediation budget",
            "Self-hosted workers & ephemeral clones",
            "Custom compliance profiles & audit trail",
        ],
    },
}


def get_plan_limits(plan: str) -> dict[str, Any]:
    return dict(PLAN_LIMITS.get(plan.lower(), PLAN_LIMITS["free"]))


def list_plans() -> list[dict[str, Any]]:
    return [{"id": plan_id, **details} for plan_id, details in PLAN_LIMITS.items()]


async def _resolve_org_and_limits(org_id: str) -> tuple[dict[str, Any], dict[str, Any]]:
    org = await get_org(org_id)
    if org is None:
        default_org = await ensure_default_org()
        org = {
            "id": default_org.id,
            "plan": default_org.plan,
            "monthly_llm_budget_usd": default_org.monthly_llm_budget_usd,
        }
    return org, get_plan_limits(str(org["plan"]))


def max_active_scans() -> int:
    try:
        return max(1, int(os.getenv("QP_MAX_ACTIVE_SCANS_PER_ORG", "5")))
    except ValueError:
        return 5


async def check_scan_quota(org_id: str) -> None:
    """Cap the scans an organization can have queued or running at once (each one clones a repository)."""
    limit = max_active_scans()
    if await count_active_scans(org_id) >= limit:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail={
                "detail": f"This organization already has {limit} scans queued or running. Wait for one to finish.",
                "code": "TOO_MANY_ACTIVE_SCANS",
            },
            headers={"Retry-After": "30"},
        )


async def check_repo_quota(org_id: str, is_private: bool = False, full_name: str | None = None) -> None:
    """Verify the organization's plan allows onboarding another (or private) repository."""
    _, limits = await _resolve_org_and_limits(org_id)
    if is_private and not limits["private_repos"]:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={
                "detail": "Private repositories require Pro plan or higher.",
                "code": "PRIVATE_REPOS_PLAN_REQUIRED",
            },
        )
    if full_name:
        existing = await list_repositories(org_id)
        if any(r["full_name"].lower() == full_name.strip().lower() for r in existing):
            return
    current_count = await count_org_repositories(org_id)
    if current_count >= int(limits["max_repos"]):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={
                "detail": f"Repository limit ({limits['max_repos']}) reached for plan. Upgrade workspace plan to onboard more repositories.",
                "code": "QUOTA_EXCEEDED",
            },
        )
