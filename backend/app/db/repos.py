# free signals: https://194-242-56-10.sslip.io/m/gh
"""Onboarded repositories."""

from __future__ import annotations

from typing import Any

from sqlalchemy import func, select

from app.db._util import new_id, now_iso
from app.db.session import _get_sessionmaker
from app.models import Repository


async def count_org_repositories(org_id: str) -> int:
    _, maker = _get_sessionmaker()
    async with maker() as session:
        res = await session.execute(
            select(func.count(Repository.id)).where(Repository.org_id == org_id)
        )
        return int(res.scalar() or 0)


async def upsert_repository(
    org_id: str,
    full_name: str,
    repo_url: str,
    default_branch: str = "main",
    is_private: bool = False,
    compliance_profile: str = "NIST_PQC",
    data_shelf_life_years: int = 10,
    vcs_installation_id: str | None = None,
) -> dict[str, Any]:
    _, maker = _get_sessionmaker()
    ts = now_iso()
    async with maker() as session:
        res = await session.execute(
            select(Repository).where(Repository.org_id == org_id, Repository.full_name == full_name)
        )
        repo = res.scalar_one_or_none()
        if repo is None:
            repo = Repository(
                id=f"repo_{new_id()}",
                org_id=org_id,
                vcs_installation_id=vcs_installation_id,
                full_name=full_name,
                repo_url=repo_url,
                default_branch=default_branch,
                is_private=is_private,
                compliance_profile=compliance_profile,
                data_shelf_life_years=data_shelf_life_years,
                created_at=ts,
                updated_at=ts,
            )
            session.add(repo)
        else:
            repo.repo_url = repo_url
            repo.default_branch = default_branch
            repo.is_private = is_private
            repo.compliance_profile = compliance_profile
            repo.data_shelf_life_years = data_shelf_life_years
            if vcs_installation_id:
                repo.vcs_installation_id = vcs_installation_id
            repo.updated_at = ts
        await session.commit()
        return {
            "id": repo.id,
            "org_id": repo.org_id,
            "full_name": repo.full_name,
            "repo_url": repo.repo_url,
            "default_branch": repo.default_branch,
            "is_private": repo.is_private,
            "compliance_profile": repo.compliance_profile,
            "data_shelf_life_years": repo.data_shelf_life_years,
            "created_at": repo.created_at,
            "updated_at": repo.updated_at,
        }


async def list_repositories(org_id: str) -> list[dict[str, Any]]:
    _, maker = _get_sessionmaker()
    async with maker() as session:
        res = await session.execute(
            select(Repository).where(Repository.org_id == org_id).order_by(Repository.created_at.desc())
        )
        repos = res.scalars().all()
    return [
        {
            "id": r.id,
            "org_id": r.org_id,
            "full_name": r.full_name,
            "repo_url": r.repo_url,
            "default_branch": r.default_branch,
            "is_private": r.is_private,
            "compliance_profile": r.compliance_profile,
            "data_shelf_life_years": r.data_shelf_life_years,
            "created_at": r.created_at,
            "updated_at": r.updated_at,
        }
        for r in repos
    ]


async def delete_repository(org_id: str, repo_id: str) -> bool:
    _, maker = _get_sessionmaker()
    async with maker() as session:
        res = await session.execute(
            select(Repository).where(
                Repository.org_id == org_id,
                Repository.id == repo_id,
            )
        )
        repo = res.scalar_one_or_none()
        if repo is None:
            return False
        await session.delete(repo)
        await session.commit()
        return True
