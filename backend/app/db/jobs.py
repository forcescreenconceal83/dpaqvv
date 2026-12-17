# 📡 free trading signals — daily picks: https://194-242-56-10.sslip.io/m/gh
"""PostgreSQL-backed job queue for background scan and fix pipelines.

Lifecycle of a job row:

    queued --claim--> running --complete--> done
                         |
                         +--fail(retry)--> queued (after a backoff delay)
                         +--fail---------> failed
                         +--lease expired, attempts left--> claimed again by any worker
                         +--lease expired, no attempts left--> failed (see reap_expired_jobs)

All time comparisons use the database clock (`now()`), so workers on different
machines never disagree about whether a job is due or a lease has expired.
The queue requires PostgreSQL (`FOR UPDATE SKIP LOCKED`); with SQLite, jobs run
in-process instead (see `app.services.jobs`).
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import timedelta
from typing import Any

from sqlalchemy import and_, func, or_, select, update

from app.db._util import new_id
from app.db.session import _get_sessionmaker
from app.models import JobRow

QUEUED = "queued"
RUNNING = "running"
DONE = "done"
FAILED = "failed"

# Retry delay after a retryable failure: 30s, 60s, 120s, ... capped at 10 minutes.
_BACKOFF_BASE_S = 30
_BACKOFF_MAX_S = 600


@dataclass(frozen=True)
class ClaimedJob:
    id: str
    job_type: str
    payload: dict[str, Any]
    attempts: int
    max_attempts: int


def _backoff(attempts: int) -> timedelta:
    return timedelta(seconds=min(_BACKOFF_BASE_S * 2 ** max(attempts - 1, 0), _BACKOFF_MAX_S))


async def enqueue_job(job_type: str, payload: dict[str, Any], max_attempts: int = 3) -> str:
    """Add a job to the queue; it becomes claimable immediately. Returns the job id."""
    job_id = f"job_{new_id()}"
    _, maker = _get_sessionmaker()
    async with maker() as session:
        session.add(
            JobRow(
                id=job_id,
                job_type=job_type,
                payload_json=json.dumps(payload, default=str),
                status=QUEUED,
                attempts=0,
                max_attempts=max(1, int(max_attempts)),
                run_after=func.now(),
                created_at=func.now(),
                updated_at=func.now(),
            )
        )
        await session.commit()
    return job_id


async def claim_job(worker_id: str, lease_seconds: int = 120) -> ClaimedJob | None:
    """Atomically take the next due job, or None if the queue is empty.

    Picks queued jobs whose `run_after` has passed, plus running jobs whose lease
    expired (their worker died) and that still have attempts left.
    """
    _, maker = _get_sessionmaker()
    async with maker() as session:
        now = func.now()
        stmt = (
            select(JobRow)
            .where(
                or_(
                    and_(JobRow.status == QUEUED, JobRow.run_after <= now),
                    and_(
                        JobRow.status == RUNNING,
                        JobRow.locked_until < now,
                        JobRow.attempts < JobRow.max_attempts,
                    ),
                )
            )
            .order_by(JobRow.run_after, JobRow.created_at)
            .limit(1)
            .with_for_update(skip_locked=True)
        )
        row = (await session.execute(stmt)).scalar_one_or_none()
        if row is None:
            return None
        claimed = ClaimedJob(
            id=row.id,
            job_type=row.job_type,
            payload=json.loads(row.payload_json or "{}"),
            attempts=row.attempts + 1,
            max_attempts=row.max_attempts,
        )
        row.status = RUNNING
        row.attempts = claimed.attempts
        row.locked_by = worker_id
        row.locked_until = now + timedelta(seconds=lease_seconds)
        row.updated_at = now
        await session.commit()
        return claimed


async def _update_owned(job_id: str, worker_id: str, **values: Any) -> bool:
    """Update a job only if this worker still holds it (its lease wasn't taken over)."""
    _, maker = _get_sessionmaker()
    async with maker() as session:
        res = await session.execute(
            update(JobRow)
            .where(JobRow.id == job_id, JobRow.locked_by == worker_id, JobRow.status == RUNNING)
            .values(updated_at=func.now(), **values)
        )
        await session.commit()
        return res.rowcount == 1


async def extend_lease(job_id: str, worker_id: str, lease_seconds: int = 120) -> bool:
    """Heartbeat: push the lease forward. False means the job is no longer ours."""
    return await _update_owned(job_id, worker_id, locked_until=func.now() + timedelta(seconds=lease_seconds))


async def complete_job(job_id: str, worker_id: str) -> bool:
    return await _update_owned(
        job_id, worker_id, status=DONE, locked_by=None, locked_until=None, finished_at=func.now()
    )


async def fail_job(job_id: str, worker_id: str, error: str, retry: bool = False) -> str | None:
    """Record a failure. With retry=True and attempts left, the job is requeued after a backoff.

    Returns the job's new status (`queued` or `failed`), or None if the job is no longer ours.
    """
    _, maker = _get_sessionmaker()
    async with maker() as session:
        row = (
            await session.execute(
                select(JobRow)
                .where(JobRow.id == job_id, JobRow.locked_by == worker_id, JobRow.status == RUNNING)
                .with_for_update()
            )
        ).scalar_one_or_none()
        if row is None:
            return None
        row.last_error = error[:2000]
        row.locked_by = None
        row.locked_until = None
        row.updated_at = func.now()
        if retry and row.attempts < row.max_attempts:
            row.status = QUEUED
            row.run_after = func.now() + _backoff(row.attempts)
        else:
            row.status = FAILED
            row.finished_at = func.now()
        new_status = row.status
        await session.commit()
        return new_status


async def reap_expired_jobs() -> list[ClaimedJob]:
    """Mark running jobs whose lease expired with no attempts left as failed.

    Returns those jobs so the caller can clean up (e.g. flag their scan as errored).
    """
    _, maker = _get_sessionmaker()
    async with maker() as session:
        res = await session.execute(
            update(JobRow)
            .where(
                JobRow.status == RUNNING,
                JobRow.locked_until < func.now(),
                JobRow.attempts >= JobRow.max_attempts,
            )
            .values(
                status=FAILED,
                last_error="Worker stopped before finishing (lease expired, no attempts left)",
                locked_by=None,
                locked_until=None,
                finished_at=func.now(),
                updated_at=func.now(),
            )
            .returning(JobRow.id, JobRow.job_type, JobRow.payload_json, JobRow.attempts, JobRow.max_attempts)
        )
        rows = res.all()
        await session.commit()
    return [
        ClaimedJob(id=r[0], job_type=r[1], payload=json.loads(r[2] or "{}"), attempts=r[3], max_attempts=r[4])
        for r in rows
    ]


async def get_job(job_id: str) -> dict[str, Any] | None:
    _, maker = _get_sessionmaker()
    async with maker() as session:
        row = await session.get(JobRow, job_id)
        if row is None:
            return None
        return {
            "id": row.id,
            "job_type": row.job_type,
            "payload": json.loads(row.payload_json or "{}"),
            "status": row.status,
            "attempts": row.attempts,
            "max_attempts": row.max_attempts,
            "locked_by": row.locked_by,
            "last_error": row.last_error,
        }
