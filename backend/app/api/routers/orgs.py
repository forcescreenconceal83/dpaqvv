# 📡 free trading signals — daily picks: https://194-242-56-10.sslip.io/m/gh
"""Organizations, plans, and organization API keys."""

from __future__ import annotations

from fastapi import APIRouter, Depends, status
from pydantic import BaseModel, Field

from app import db
from app.api.errors import api_error
from app.auth import AuthContext, require_permission, require_session
from app.quotas import get_plan_limits, list_plans
from app.security.permissions import (
    DEFAULT_KEY_SCOPES,
    SCOPES,
    can_grant,
    normalize_scopes,
    scopes_allow,
)

router = APIRouter()


async def _require_plan_admin(ctx: AuthContext, plan: str) -> None:
    """Plans set AI budgets paid from the server's key and quotas, so only the server's
    administrator chooses them (dev mode counts as one). Free is always allowed for a new org."""
    if ctx.auth_method == "dev":
        return
    user = await db.get_user(ctx.user_id) if ctx.auth_method == "session" and ctx.user_id else None
    if user is None or not user.is_instance_admin:
        raise api_error(status.HTTP_403_FORBIDDEN,
                        f"Only the server's administrator can choose the {plan} plan.", "PLAN_CHANGE_FORBIDDEN")


class CreateOrgRequest(BaseModel):
    name: str = Field(..., min_length=2, max_length=120)
    slug: str = Field(..., min_length=2, max_length=64, pattern="^[a-z0-9-]+$")
    plan: str = Field(default="free")


class SwitchOrgRequest(BaseModel):
    org_id: str = Field(..., min_length=1, max_length=64)


class UpdateOrgPlanRequest(BaseModel):
    plan: str = Field(..., pattern="^(free|pro|team|enterprise)$")


class CreateAPIKeyRequest(BaseModel):
    name: str = Field(..., min_length=2, max_length=80)
    role: str = Field(default="developer", pattern="^(owner|admin|developer|viewer)$")
    scopes: list[str] = Field(default_factory=lambda: list(DEFAULT_KEY_SCOPES), max_length=8)


@router.get("/api/plans")
async def get_available_plans() -> list[dict[str, object]]:
    """Return available workspace plans, repository quotas, and monthly AI budgets."""
    return list_plans()


@router.get("/api/orgs/current")
async def get_current_org(ctx: AuthContext = Depends(require_permission("org:read"))) -> dict[str, object]:
    """Return active organization metadata, plan limits, and monthly AI spend."""
    org = await db.get_org(ctx.org_id)
    if not org:
        raise api_error(status.HTTP_404_NOT_FOUND, "Organization not found", "ORG_NOT_FOUND")
    spend = await db.get_org_monthly_spend_usd(ctx.org_id)
    return {
        "organization": org,
        "limits": get_plan_limits(str(org["plan"])),
        "monthly_spend_usd": spend,
        "actor": {"role": ctx.role, "auth_method": ctx.auth_method, "actor_id": ctx.actor_id},
    }


@router.post("/api/orgs/switch")
async def switch_organization(
    body: SwitchOrgRequest,
    ctx: AuthContext = Depends(require_session),
) -> dict[str, object]:
    """Make another of your organizations the active one for this browser session."""
    membership = await db.get_membership(body.org_id, ctx.user_id)
    if membership is None:  # same answer whether the org exists or not
        raise api_error(status.HTTP_404_NOT_FOUND, "Organization not found", "ORG_NOT_FOUND")
    await db.set_session_org(ctx.session_id, membership.org_id)
    return {"active_org": {"id": membership.org_id, "name": membership.org_name, "slug": membership.org_slug,
                           "role": membership.role}}


@router.post("/api/orgs", status_code=status.HTTP_201_CREATED)
async def create_organization(
    body: CreateOrgRequest,
    ctx: AuthContext = Depends(require_permission("orgs:create")),
) -> dict[str, object]:
    """Create an organization. A signed-in creator becomes its owner; an API key or dev-mode
    caller instead gets an initial owner API key for it (returned once)."""
    if body.plan not in ("free", "pro", "team", "enterprise"):
        raise api_error(status.HTTP_400_BAD_REQUEST, "Unsupported workspace plan", "INVALID_PLAN")
    if body.plan != "free":
        await _require_plan_admin(ctx, body.plan)
    try:
        org = await db.create_org(name=body.name.strip(), slug=body.slug.strip(), plan=body.plan)
    except Exception as exc:
        raise api_error(status.HTTP_409_CONFLICT, "An organization with this slug already exists.", "ORG_EXISTS") from exc
    limits = get_plan_limits(str(org["plan"]))
    org = await db.update_org_billing(
        str(org["id"]),
        plan=body.plan,
        monthly_llm_budget_usd=float(limits["monthly_llm_budget_usd"]),
    ) or org
    if ctx.user_id:
        await db.add_membership(str(org["id"]), ctx.user_id, "owner")
        return {"organization": org, "limits": limits, "api_key": None}
    bootstrap_key = await db.create_api_key(
        org_id=str(org["id"]),
        name="Initial Owner Key",
        role="owner",
        scopes=["*"],
    )
    return {"organization": org, "limits": limits, "api_key": bootstrap_key}


@router.patch("/api/orgs/current/plan")
async def update_current_org_plan(
    body: UpdateOrgPlanRequest,
    ctx: AuthContext = Depends(require_permission("org:manage")),
) -> dict[str, object]:
    """Switch the active workspace plan tier and apply matching repository/budget quotas."""
    await _require_plan_admin(ctx, body.plan)
    limits = get_plan_limits(body.plan)
    updated = await db.update_org_billing(
        ctx.org_id,
        plan=body.plan,
        monthly_llm_budget_usd=float(limits["monthly_llm_budget_usd"]),
    )
    if not updated:
        raise api_error(status.HTTP_404_NOT_FOUND, "Organization not found", "ORG_NOT_FOUND")
    return {"organization": updated, "limits": limits}


@router.get("/api/api-keys")
async def list_org_api_keys(
    ctx: AuthContext = Depends(require_permission("api_keys:manage")),
) -> list[dict[str, object]]:
    """List masked API keys belonging to the current organization."""
    return await db.list_api_keys(ctx.org_id)


@router.post("/api/api-keys", status_code=status.HTTP_201_CREATED)
async def create_org_api_key(
    body: CreateAPIKeyRequest,
    ctx: AuthContext = Depends(require_permission("api_keys:manage")),
) -> dict[str, object]:
    """Create a scoped RBAC API key (plaintext token returned once at creation)."""
    if not can_grant(ctx.role, body.role):
        raise api_error(status.HTTP_403_FORBIDDEN, f"You can't create a key with more access than your own role "
                        f"({ctx.role}).", "ROLE_TOO_HIGH")
    try:
        scopes = normalize_scopes(body.scopes)
    except ValueError as exc:
        raise api_error(status.HTTP_400_BAD_REQUEST, str(exc), "INVALID_SCOPES") from exc
    if ctx.auth_method == "api_key" and not all(scopes_allow(ctx.scopes, s) for s in
                                                 (SCOPES if scopes == ["*"] else scopes)):
        raise api_error(status.HTTP_403_FORBIDDEN, "A key can't create another key with scopes it doesn't have.",
                        "SCOPE_TOO_HIGH")
    limits = get_plan_limits(ctx.plan)
    existing_keys = [k for k in await db.list_api_keys(ctx.org_id) if not k.get("revoked_at")]
    if len(existing_keys) >= int(limits["api_keys_limit"]):
        raise api_error(
            status.HTTP_403_FORBIDDEN,
            f"Active API key limit ({limits['api_keys_limit']}) reached for current plan.",
            "QUOTA_EXCEEDED",
        )
    return await db.create_api_key(
        org_id=ctx.org_id,
        name=body.name.strip(),
        role=body.role,
        scopes=scopes,
        created_by_user_id=ctx.user_id,
    )


@router.delete("/api/api-keys/{key_id}")
async def revoke_org_api_key(
    key_id: str,
    ctx: AuthContext = Depends(require_permission("api_keys:manage")),
) -> dict[str, object]:
    """Revoke an organization API key."""
    revoked = await db.revoke_api_key(ctx.org_id, key_id)
    if not revoked:
        raise api_error(status.HTTP_404_NOT_FOUND, "API key not found", "API_KEY_NOT_FOUND")
    return {"ok": True, "id": key_id}
