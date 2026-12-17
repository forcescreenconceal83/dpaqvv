"""Organizations (tenants), plans and monthly LLM spend."""

from __future__ import annotations

from typing import Any

from app.db._util import new_id, now_iso
from app.db.session import _get_sessionmaker
from app.models import (
    Organization,
)

DEFAULT_ORG_ID = "org_default"


_PLAN_DEFAULT_BUDGETS = {
    "free": 5.0,
    "pro": 50.0,
    "team": 200.0,
    "enterprise": 2500.0,
}


async def ensure_default_org() -> Organization:
    _, maker = _get_sessionmaker()
    async with maker() as session:
        existing = await session.get(Organization, DEFAULT_ORG_ID)
        if existing is not None:
            return existing
        ts = now_iso()
        org = Organization(
            id=DEFAULT_ORG_ID,
            name="Default Workspace",
            slug="default",
            plan="free",
            monthly_llm_budget_usd=5.0,
            created_at=ts,
            updated_at=ts,
        )
        session.add(org)
        try:
            await session.commit()
            return org
        except Exception:
            await session.rollback()
            existing = await session.get(Organization, DEFAULT_ORG_ID)
            if existing is not None:
                return existing
            raise


async def create_org(name: str, slug: str, plan: str = "free") -> dict[str, Any]:
    await ensure_default_org()
    _, maker = _get_sessionmaker()
    clean_slug = slug.strip().lower().replace(" ", "-")
    org_id = f"org_{new_id()}"
    ts = now_iso()
    budget = _PLAN_DEFAULT_BUDGETS.get(plan, 5.0)
    org = Organization(
        id=org_id,
        name=name.strip(),
        slug=clean_slug,
        plan=plan,
        monthly_llm_budget_usd=budget,
        created_at=ts,
        updated_at=ts,
    )
    async with maker() as session:
        session.add(org)
        await session.commit()
    return {
        "id": org.id,
        "name": org.name,
        "slug": org.slug,
        "plan": org.plan,
        "monthly_llm_budget_usd": org.monthly_llm_budget_usd,
        "created_at": org.created_at,
    }


async def get_org(org_id: str) -> dict[str, Any] | None:
    _, maker = _get_sessionmaker()
    async with maker() as session:
        org = await session.get(Organization, org_id)
        if org is None:
            return None
        return {
            "id": org.id,
            "name": org.name,
            "slug": org.slug,
            "plan": org.plan,
            "monthly_llm_budget_usd": org.monthly_llm_budget_usd,
            "created_at": org.created_at,
            "updated_at": org.updated_at,
        }


async def update_org_billing(
    org_id: str,
    plan: str,
    monthly_llm_budget_usd: float | None = None,
) -> dict[str, Any] | None:
    _, maker = _get_sessionmaker()
    async with maker() as session:
        org = await session.get(Organization, org_id)
        if org is None:
            return None
        org.plan = plan
        org.monthly_llm_budget_usd = (
            monthly_llm_budget_usd
            if monthly_llm_budget_usd is not None
            else _PLAN_DEFAULT_BUDGETS.get(plan, org.monthly_llm_budget_usd)
        )
        org.updated_at = now_iso()
        await session.commit()
        return {
            "id": org.id,
            "name": org.name,
            "slug": org.slug,
            "plan": org.plan,
            "monthly_llm_budget_usd": org.monthly_llm_budget_usd,
            "created_at": org.created_at,
            "updated_at": org.updated_at,
        }


async def get_org_monthly_spend_usd(org_id: str) -> float:
    """This calendar month's AI spend (the llm_usage ledger: scans, fixes, questions, refinements)."""
    from app.db.llm import month_llm_spend

    return await month_llm_spend(org_id)
