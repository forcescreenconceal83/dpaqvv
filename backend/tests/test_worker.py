# 📡 free trading signals — daily picks: https://194-242-56-10.sslip.io/m/gh
"""Worker + dispatch on PostgreSQL: API -> jobs table -> worker, failures, crash recovery, shutdown.

Runs only against PostgreSQL (set TEST_DATABASE_URL). The scan/fix pipelines are
replaced with fakes, so no repository is cloned and no LLM is called.
"""

from __future__ import annotations

import asyncio
import os

import httpx
import pytest
from sqlalchemy import func, update

from app import db
from app.db.session import _get_sessionmaker
from app.models import JobRow
from app.schemas import ScanStatus

pytestmark = pytest.mark.skipif(
    not os.getenv("TEST_DATABASE_URL", "").strip(),
    reason="worker tests need PostgreSQL (set TEST_DATABASE_URL)",
)


async def _wait_for(predicate, timeout: float = 10.0) -> None:
    deadline = asyncio.get_running_loop().time() + timeout
    while not await predicate():
        if asyncio.get_running_loop().time() > deadline:
            raise AssertionError("condition not met in time")
        await asyncio.sleep(0.05)


async def _job_statuses() -> list[str]:
    _, maker = _get_sessionmaker()
    async with maker() as session:
        from sqlalchemy import select

        return list((await session.execute(select(JobRow.status))).scalars())


@pytest.fixture
def fake_pipelines(monkeypatch: pytest.MonkeyPatch):
    calls: dict[str, list] = {"scan": [], "fix": []}

    async def fake_scan(**kwargs):
        calls["scan"].append(kwargs)
        await db.update_scan(kwargs["scan_id"], status=ScanStatus.DONE)

    async def fake_fix(scan_id: str):
        calls["fix"].append(scan_id)

    monkeypatch.setattr("app.worker.run_scan_pipeline", fake_scan)
    monkeypatch.setattr("app.worker.run_fix_pipeline", fake_fix)
    monkeypatch.setattr("app.worker.POLL_INTERVAL_SECONDS", 0.05)
    return calls


async def test_api_scan_runs_on_the_embedded_worker(monkeypatch, fake_pipelines) -> None:
    """QP_MODE=all: POST /api/scans queues a job that the API process's own worker executes."""
    from app.main import app

    monkeypatch.setenv("QP_MODE", "all")
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t") as client:
            r = await client.post("/api/scans", json={"repo_url": "https://github.com/acme/app"})
            assert r.status_code == 202
            scan_id = r.json()["scan_id"]

        async def scan_done():
            scan = await db.get_scan(scan_id, include_findings=False)
            return scan is not None and scan.status == ScanStatus.DONE

        await _wait_for(scan_done)

    assert fake_pipelines["scan"][0]["scan_id"] == scan_id
    assert fake_pipelines["scan"][0]["repo_url"] == "https://github.com/acme/app"
    assert await _job_statuses() == ["done"]


async def test_api_only_mode_queues_without_running(monkeypatch, fake_pipelines) -> None:
    """QP_MODE=api: the job waits in the queue for a separate worker process."""
    from app.main import app

    monkeypatch.setenv("QP_MODE", "api")
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t") as client:
            r = await client.post("/api/scans", json={"repo_url": "https://github.com/acme/app"})
            assert r.status_code == 202
        await asyncio.sleep(0.3)

    assert fake_pipelines["scan"] == []
    assert await _job_statuses() == ["queued"]

    # a separate worker picks it up
    from app.worker import run_one_job

    assert await run_one_job("separate-worker") is True
    assert len(fake_pipelines["scan"]) == 1
    assert await _job_statuses() == ["done"]


async def test_failed_job_is_recorded_and_not_retried(monkeypatch) -> None:
    from app.worker import run_one_job

    async def broken_scan(**kwargs):
        raise RuntimeError("clone failed")

    monkeypatch.setattr("app.worker.run_scan_pipeline", broken_scan)
    job_id = await db.enqueue_job("scan", {"scan_id": "s1", "repo_url": "https://github.com/a/b"})

    assert await run_one_job("w") is True
    job = await db.get_job(job_id)
    assert job["status"] == "failed"
    assert job["last_error"] == "RuntimeError: clone failed"
    assert await run_one_job("w") is False  # nothing left to run


async def test_fix_precondition_failure_restores_previous_status(monkeypatch) -> None:
    from app.worker import run_one_job

    async def precondition_fails(scan_id: str):
        raise ValueError("nothing to fix")

    monkeypatch.setattr("app.worker.run_fix_pipeline", precondition_fails)
    await db.create_scan(scan_id="s2", repo_url="https://github.com/a/b", compliance_profile="NIST_PQC",
                         data_shelf_life_years=10)
    await db.update_scan("s2", status=ScanStatus.FIXING)
    await db.enqueue_job("fix", {"scan_id": "s2", "prev_status": "done"}, max_attempts=1)

    await run_one_job("w")
    scan = await db.get_scan("s2", include_findings=False)
    assert scan.status == ScanStatus.DONE


async def test_abandoned_job_marks_its_scan_as_errored() -> None:
    """A worker died mid-fix (fixes are never retried): the scan must not stay 'fixing' forever."""
    from app.worker import run_one_job

    await db.create_scan(scan_id="s3", repo_url="https://github.com/a/b", compliance_profile="NIST_PQC",
                         data_shelf_life_years=10)
    await db.update_scan("s3", status=ScanStatus.FIXING)
    job_id = await db.enqueue_job("fix", {"scan_id": "s3"}, max_attempts=1)
    await db.claim_job("crashed-worker")

    _, maker = _get_sessionmaker()
    async with maker() as session:  # simulate the crashed worker's lease running out
        await session.execute(
            update(JobRow).where(JobRow.id == job_id).values(locked_until=func.now() - func.make_interval(0, 0, 0, 0, 0, 0, 1))
        )
        await session.commit()

    assert await run_one_job("healthy-worker") is False  # reaps, nothing to claim
    scan = await db.get_scan("s3", include_findings=False)
    assert scan.status == ScanStatus.ERROR
    assert "worker stopped" in scan.error_message
    events = await db.list_trace_events("s3")
    assert events[-1].event_type.value == "error"
    assert (await db.get_job(job_id))["status"] == "failed"


async def test_shutdown_mid_job_hands_the_job_back(monkeypatch) -> None:
    from app.worker import run_worker

    started = asyncio.Event()

    async def slow_scan(**kwargs):
        started.set()
        await asyncio.sleep(60)

    monkeypatch.setattr("app.worker.run_scan_pipeline", slow_scan)
    job_id = await db.enqueue_job("scan", {"scan_id": "s4", "repo_url": "https://github.com/a/b"}, max_attempts=3)

    task = asyncio.create_task(run_worker(asyncio.Event(), "w"))
    await asyncio.wait_for(started.wait(), 5)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task

    job = await db.get_job(job_id)
    assert job["status"] == "queued"  # back in the queue for another worker
    assert job["locked_by"] is None
    assert job["last_error"] == "Worker shut down while running"
