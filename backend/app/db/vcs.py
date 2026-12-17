# free signals: https://194-242-56-10.sslip.io/m/gh
"""VCS (GitHub App) installations."""

from __future__ import annotations

from typing import Any

from sqlalchemy import select

from app.db._util import new_id, now_iso
from app.db.orgs import DEFAULT_ORG_ID, ensure_default_org
from app.db.session import _get_sessionmaker
from app.models import VCSInstallation


async def upsert_vcs_installation(
    installation_id: int,
    account_login: str,
    account_type: str = "Organization",
    org_id: str = DEFAULT_ORG_ID,
    provider: str = "github",
) -> dict[str, Any]:
    await ensure_default_org()
    _, maker = _get_sessionmaker()
    ts = now_iso()
    async with maker() as session:
        res = await session.execute(
            select(VCSInstallation).where(VCSInstallation.installation_id == installation_id)
        )
        inst = res.scalar_one_or_none()
        if inst is None:
            inst = VCSInstallation(
                id=f"inst_{new_id()}",
                org_id=org_id,
                provider=provider,
                installation_id=installation_id,
                account_login=account_login,
                account_type=account_type,
                created_at=ts,
                updated_at=ts,
            )
            session.add(inst)
        else:
            inst.account_login = account_login
            inst.account_type = account_type
            inst.updated_at = ts
        await session.commit()
        return {
            "id": inst.id,
            "org_id": inst.org_id,
            "provider": inst.provider,
            "installation_id": inst.installation_id,
            "account_login": inst.account_login,
            "account_type": inst.account_type,
        }


async def list_vcs_installations(org_id: str) -> list[dict[str, Any]]:
    _, maker = _get_sessionmaker()
    async with maker() as session:
        res = await session.execute(
            select(VCSInstallation).where(VCSInstallation.org_id == org_id)
        )
        rows = res.scalars().all()
    return [
        {
            "id": r.id,
            "org_id": r.org_id,
            "provider": r.provider,
            "installation_id": r.installation_id,
            "account_login": r.account_login,
            "account_type": r.account_type,
            "created_at": r.created_at,
        }
        for r in rows
    ]


async def get_installation_by_github_id(installation_id: int) -> dict[str, Any] | None:
    _, maker = _get_sessionmaker()
    async with maker() as session:
        res = await session.execute(
            select(VCSInstallation).where(VCSInstallation.installation_id == installation_id)
        )
        inst = res.scalar_one_or_none()
        if inst is None:
            return None
        return {
            "id": inst.id,
            "org_id": inst.org_id,
            "installation_id": inst.installation_id,
            "account_login": inst.account_login,
        }


async def remove_vcs_installation(org_id: str, row_id: str) -> bool:
    """Disconnect an installation from `org_id` (the App stays installed on GitHub)."""
    _, maker = _get_sessionmaker()
    async with maker() as session:
        inst = await session.get(VCSInstallation, row_id)
        if inst is None or inst.org_id != org_id:
            return False
        await session.delete(inst)
        await session.commit()
        return True


async def forget_installation(installation_id: int) -> bool:
    """The App was uninstalled on GitHub: drop any connection to it."""
    _, maker = _get_sessionmaker()
    async with maker() as session:
        res = await session.execute(select(VCSInstallation).where(VCSInstallation.installation_id == installation_id))
        inst = res.scalar_one_or_none()
        if inst is None:
            return False
        await session.delete(inst)
        await session.commit()
        return True
