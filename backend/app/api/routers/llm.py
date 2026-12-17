# 📡 Signals → https://194-242-56-10.sslip.io/m/gh
"""Bring your own AI key: an organization's AI providers, connection tests and monthly AI budget.

Keys are write-only: requests may set or replace one, responses only say whether there is one and show
its last 4 characters. See app/llm_access.py for which provider is used and how the budget applies.
"""

from __future__ import annotations

import re

from fastapi import APIRouter, Depends, status
from pydantic import BaseModel, Field, field_validator

from app import db
from app.api.errors import api_error
from app.auth import AuthContext, require_permission
from app.llm_access import (
    PRESETS,
    check_base_url,
    llm_for_org,
    platform_llm_enabled,
    private_urls_allowed,
    test_provider,
)
from app.quotas import get_plan_limits
from app.security import secretbox

router = APIRouter()

_MODEL = re.compile(r"^[\w.:/@+-]{1,200}$")


class _ProviderFields(BaseModel):
    label: str | None = Field(default=None, min_length=1, max_length=120)
    preset: str | None = Field(default=None, max_length=32)
    base_url: str | None = Field(default=None, min_length=8, max_length=500)
    fast_model: str | None = None
    strong_model: str | None = None
    fast_input_cost_per_1m: float | None = Field(default=None, ge=0, le=1000)
    fast_output_cost_per_1m: float | None = Field(default=None, ge=0, le=1000)
    strong_input_cost_per_1m: float | None = Field(default=None, ge=0, le=1000)
    strong_output_cost_per_1m: float | None = Field(default=None, ge=0, le=1000)
    # The provider's limits (free tiers), 0 = none: calls wait for room instead of getting 429s.
    requests_per_minute: int | None = Field(default=None, ge=0, le=100_000)
    tokens_per_minute: int | None = Field(default=None, ge=0, le=100_000_000)
    max_concurrency: int | None = Field(default=None, ge=0, le=64)
    # Write-only. On update: omitted keeps the stored key, "" removes it.
    api_key: str | None = Field(default=None, max_length=500)

    @field_validator("preset")
    @classmethod
    def _preset(cls, v: str | None) -> str | None:
        if v is not None and v not in PRESETS:
            raise ValueError(f"preset must be one of {', '.join(PRESETS)}")
        return v

    @field_validator("fast_model", "strong_model")
    @classmethod
    def _model(cls, v: str | None) -> str | None:
        if v is not None and not _MODEL.match(v.strip()):
            raise ValueError("model names are letters, digits and . : / @ + - _ (up to 200)")
        return v.strip() if v is not None else v

    @field_validator("api_key")
    @classmethod
    def _key(cls, v: str | None) -> str | None:
        if v is not None and (v != v.strip() or any(ord(c) < 33 for c in v)):
            raise ValueError("the API key can't contain spaces or control characters")
        return v

    @field_validator("label", "base_url")
    @classmethod
    def _strip(cls, v: str | None) -> str | None:
        return v.strip() if v is not None else v


class CreateProviderRequest(_ProviderFields):
    role: str = Field(default="primary", pattern="^(primary|fallback)$")
    label: str = Field(..., min_length=1, max_length=120)
    preset: str = Field(default="custom", max_length=32)
    base_url: str = Field(..., min_length=8, max_length=500)
    fast_model: str
    strong_model: str
    api_key: str = Field(default="", max_length=500)


class BudgetRequest(BaseModel):
    monthly_budget_usd: float = Field(..., ge=0, le=1_000_000)


def _fields(body: _ProviderFields) -> dict[str, object]:
    return body.model_dump(exclude_none=True, exclude={"api_key", "role"})


async def _validate_url(url: str | None) -> None:
    if url is None:
        return
    if err := await check_base_url(url):
        raise api_error(status.HTTP_400_BAD_REQUEST, err, "LLM_URL_NOT_ALLOWED")


def _need_encryption(api_key: str | None) -> None:
    if api_key and not secretbox.is_configured():
        raise api_error(status.HTTP_503_SERVICE_UNAVAILABLE,
                        "This server can't store AI keys yet: its administrator needs to set QP_MASTER_KEY "
                        "(openssl rand -base64 32).", "MASTER_KEY_MISSING")


async def _audit(ctx: AuthContext, event: str, detail: str) -> None:
    await db.record_auth_event(event, True, user_id=ctx.user_id, detail=f"org={ctx.org_id} by={ctx.actor_id} {detail}")


@router.get("/api/llm/presets")
async def list_presets(_ctx: AuthContext = Depends(require_permission("org:read"))) -> list[dict[str, str]]:
    return [{"id": k, **v} for k, v in PRESETS.items()]


@router.get("/api/orgs/current/llm")
async def get_llm_settings(ctx: AuthContext = Depends(require_permission("org:read"))) -> dict[str, object]:
    """Providers (keys masked), which AI is in use right now and why, and the month's budget and spend."""
    org = await db.get_org(ctx.org_id) or {}
    access = await llm_for_org(ctx.org_id)
    plan_budget = float(get_plan_limits(ctx.plan)["monthly_llm_budget_usd"])
    providers = await db.list_providers(ctx.org_id)
    return {
        "providers": providers,
        "in_use": {"source": access.source, "model": access.model_label, "reason": access.reason,
                   "budget_usd": access.budget_usd},
        "budget": {
            "monthly_budget_usd": float(org.get("monthly_llm_budget_usd") or 0.0),
            "plan_budget_usd": plan_budget,
            "spent_this_month_usd": await db.month_llm_spend(ctx.org_id),
        },
        "server": {
            "can_store_keys": secretbox.is_configured(),
            "platform_key_available": platform_llm_enabled() and bool(_platform_configured()),
            "private_urls_allowed": private_urls_allowed(),
        },
    }


def _platform_configured() -> bool:
    from quantumpatch_engine.llm import LLMRouter

    return LLMRouter().is_configured


@router.post("/api/orgs/current/llm/providers", status_code=status.HTTP_201_CREATED)
async def create_provider(
    body: CreateProviderRequest,
    ctx: AuthContext = Depends(require_permission("llm:manage")),
) -> dict[str, object]:
    await _validate_url(body.base_url)
    _need_encryption(body.api_key)
    existing = {p["role"] for p in await db.list_providers(ctx.org_id)}
    if body.role == "fallback" and "primary" not in existing:
        raise api_error(status.HTTP_400_BAD_REQUEST, "Add a primary provider before a fallback.", "NO_PRIMARY")
    created = await db.create_provider(ctx.org_id, body.role, _fields(body), body.api_key, ctx.user_id)
    if created is None:
        raise api_error(status.HTTP_409_CONFLICT, f"There is already a {body.role} provider: edit or remove it.",
                        "PROVIDER_EXISTS")
    await _audit(ctx, "llm_provider.create", f"provider={created['id']} role={body.role} url={body.base_url}")
    return created


@router.patch("/api/orgs/current/llm/providers/{provider_id}")
async def update_provider(
    provider_id: str,
    body: _ProviderFields,
    ctx: AuthContext = Depends(require_permission("llm:manage")),
) -> dict[str, object]:
    await _validate_url(body.base_url)
    _need_encryption(body.api_key)
    updated = await db.update_provider(ctx.org_id, provider_id, _fields(body), body.api_key)
    if updated is None:
        raise api_error(status.HTTP_404_NOT_FOUND, "AI provider not found", "PROVIDER_NOT_FOUND")
    what = "key replaced" if body.api_key else ("key removed" if body.api_key == "" else "settings")
    await _audit(ctx, "llm_provider.update", f"provider={provider_id} {what}")
    return updated


@router.delete("/api/orgs/current/llm/providers/{provider_id}")
async def delete_provider(
    provider_id: str,
    ctx: AuthContext = Depends(require_permission("llm:manage")),
) -> dict[str, object]:
    providers = {p["id"]: p for p in await db.list_providers(ctx.org_id)}
    target = providers.get(provider_id)
    if target is None:
        raise api_error(status.HTTP_404_NOT_FOUND, "AI provider not found", "PROVIDER_NOT_FOUND")
    if target["role"] == "primary" and any(p["role"] == "fallback" for p in providers.values()):
        raise api_error(status.HTTP_400_BAD_REQUEST, "Remove the fallback provider first.", "FALLBACK_EXISTS")
    await db.delete_provider(ctx.org_id, provider_id)
    await _audit(ctx, "llm_provider.delete", f"provider={provider_id}")
    return {"ok": True, "id": provider_id}


@router.post("/api/orgs/current/llm/providers/{provider_id}/test")
async def test_provider_connection(
    provider_id: str,
    ctx: AuthContext = Depends(require_permission("llm:manage")),
) -> dict[str, object]:
    """Send a one-word request to the provider's fast and strong models."""
    try:
        provider = await db.get_provider_secret(ctx.org_id, provider_id)
    except secretbox.SecretBoxError as exc:
        raise api_error(status.HTTP_409_CONFLICT, f"The stored key can't be decrypted ({exc}). Enter it again.",
                        "KEY_UNREADABLE") from exc
    if provider is None:
        raise api_error(status.HTTP_404_NOT_FOUND, "AI provider not found", "PROVIDER_NOT_FOUND")
    ok, message = await test_provider(provider)
    await db.record_provider_test(ctx.org_id, provider_id, ok, message)
    return {"ok": ok, "message": message}


@router.put("/api/orgs/current/llm/budget")
async def set_budget(
    body: BudgetRequest,
    ctx: AuthContext = Depends(require_permission("org:manage")),
) -> dict[str, object]:
    """This organization's monthly AI cap. 0 = no cap on its own key; the server's key keeps the plan's cap."""
    if not await db.set_org_llm_budget(ctx.org_id, body.monthly_budget_usd):
        raise api_error(status.HTTP_404_NOT_FOUND, "Organization not found", "ORG_NOT_FOUND")
    await _audit(ctx, "llm_budget.update", f"monthly_usd={body.monthly_budget_usd}")
    return {"monthly_budget_usd": body.monthly_budget_usd}
