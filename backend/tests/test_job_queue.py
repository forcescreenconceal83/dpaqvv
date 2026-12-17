"""PostgreSQL job queue: claiming, concurrency, retries, leases and crash recovery.

Runs only against PostgreSQL (set TEST_DATABASE_URL); the queue relies on
`FOR UPDATE SKIP LOCKED`, which SQLite does not support.
"""

from __future__ import annotations

import asyncio
import os

import pytest
from sqlalchemy import func, update

from app import db
from app.db.session import _get_sessionmaker
from app.models import JobRow

pytestmark = pytest.mark.skipif(
    not os.getenv("TEST_DATABASE_URL", "").strip(),
    reason="job queue tests need PostgreSQL (set TEST_DATABASE_URL)",
)


async def _set(job_id: str, **values) -> None:
    """Test helper: force column values (e.g. expire a lease) as if time had passed."""
    _, maker = _get_sessionmaker()
    async with maker() as session:
        await session.execute(update(JobRow).where(JobRow.id == job_id).values(**values))
        await session.commit()


def _seconds_ago(n: int):
    return func.now() - func.make_interval(0, 0, 0, 0, 0, 0, n)


async def test_enqueue_claim_complete() -> None:
    job_id = await db.enqueue_job("scan", {"scan_id": "s1"})

    job = await db.claim_job("worker-a")
    assert job is not None
    assert (job.id, job.job_type, job.payload, job.attempts) == (job_id, "scan", {"scan_id": "s1"}, 1)
    assert await db.claim_job("worker-b") is None  # nothing else is due

    assert await db.complete_job(job_id, "worker-a") is True
    assert (await db.get_job(job_id))["status"] == "done"


async def test_concurrent_workers_never_claim_the_same_job() -> None:
    job_ids = {await db.enqueue_job("scan", {"n": i}) for i in range(25)}

    async def worker(name: str) -> list[str]:
        got = []
        while (job := await db.claim_job(name)) is not None:
            got.append(job.id)
            await asyncio.sleep(0)  # let the other workers interleave
        return got

    results = await asyncio.gather(*(worker(f"w{i}") for i in range(5)))
    claimed = [jid for r in results for jid in r]
    assert len(claimed) == len(set(claimed)), "a job was claimed twice"
    assert set(claimed) == job_ids, "some jobs were never claimed"


async def test_retryable_failure_requeues_after_backoff() -> None:
    job_id = await db.enqueue_job("scan", {}, max_attempts=3)
    await db.claim_job("w")

    assert await db.fail_job(job_id, "w", "boom", retry=True) == "queued"
    assert await db.claim_job("w") is None  # backoff delay not over yet

    await _set(job_id, run_after=_seconds_ago(1))  # pretend the delay passed
    job = await db.claim_job("w")
    assert job is not None and job.attempts == 2
    assert (await db.get_job(job_id))["last_error"] == "boom"


async def test_non_retryable_failure_and_exhausted_retries_fail() -> None:
    a = await db.enqueue_job("fix", {}, max_attempts=3)
    await db.claim_job("w")
    assert await db.fail_job(a, "w", "bad input", retry=False) == "failed"

    b = await db.enqueue_job("scan", {}, max_attempts=1)
    await db.claim_job("w")
    assert await db.fail_job(b, "w", "boom", retry=True) == "failed"  # no attempts left


async def test_expired_lease_is_taken_over_and_old_worker_loses_ownership() -> None:
    job_id = await db.enqueue_job("scan", {}, max_attempts=3)
    await db.claim_job("crashed-worker")
    assert await db.claim_job("other") is None  # lease still valid

    await _set(job_id, locked_until=_seconds_ago(1))  # the worker died, lease ran out
    job = await db.claim_job("other")
    assert job is not None and job.id == job_id and job.attempts == 2

    # The original worker comes back: it must not be able to touch the job any more.
    assert await db.extend_lease(job_id, "crashed-worker") is False
    assert await db.complete_job(job_id, "crashed-worker") is False
    assert await db.extend_lease(job_id, "other") is True
    assert await db.complete_job(job_id, "other") is True


async def test_reaper_fails_expired_jobs_with_no_attempts_left() -> None:
    job_id = await db.enqueue_job("fix", {"scan_id": "s9"}, max_attempts=1)
    await db.claim_job("crashed-worker")
    await _set(job_id, locked_until=_seconds_ago(1))

    assert await db.claim_job("other") is None  # not retried: no attempts left
    reaped = await db.reap_expired_jobs()
    assert [(j.id, j.payload) for j in reaped] == [(job_id, {"scan_id": "s9"})]
    assert (await db.get_job(job_id))["status"] == "failed"
    assert await db.reap_expired_jobs() == []  # idempotent
