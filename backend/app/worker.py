# 📡 Trading signals: https://194-242-56-10.sslip.io/m/gh
"""Background worker: executes scan and fix jobs from the PostgreSQL job queue.

Run as a separate process (QP_MODE=api on the API server):

    python -m app.worker

or let the API server run one inside its own process (QP_MODE=all, the default).
Several workers, on one machine or many, can share the same queue safely.

Each loop iteration:
  1. reap jobs whose worker died with no attempts left (their scan is marked as errored)
  2. claim the next due job
  3. run it while a heartbeat keeps its lease alive
  4. mark it done, or failed with the error message
"""

from __future__ import annotations

import asyncio
import logging
import os
import signal
import socket
import uuid
from contextlib import suppress

from quantumpatch_engine.scanner import remove_clone

from app import db
from app.graphs.fix_graph import run_fix_pipeline
from app.graphs.scan_graph import run_scan_pipeline
from app.schemas import ScanStatus, TraceEventType

logger = logging.getLogger("quantumpatch.worker")

LEASE_SECONDS = int(os.getenv("QP_JOB_LEASE_SECONDS", "120"))
POLL_INTERVAL_SECONDS = float(os.getenv("QP_WORKER_POLL_SECONDS", "1.0"))


def _ephemeral_clones_enabled() -> bool:
    return os.getenv("EPHEMERAL_CLONES", "false").lower() in ("1", "true", "yes")


def new_worker_id() -> str:
    return f"{socket.gethostname()}:{os.getpid()}:{uuid.uuid4().hex[:6]}"


async def process_job(job: db.ClaimedJob) -> None:
    """Run one job. Returns on success; raises if the job failed."""
    payload = job.payload
    if job.job_type == "scan":
        scan_id = str(payload["scan_id"])
        # run_scan_pipeline records the error on the scan itself before re-raising
        await run_scan_pipeline(
            scan_id=scan_id,
            repo_url=str(payload["repo_url"]),
            compliance_profile=str(payload.get("compliance_profile") or "NIST_PQC"),
            data_shelf_life_years=int(payload.get("data_shelf_life_years") or 10),
        )
        if _ephemeral_clones_enabled():
            scan = await db.get_scan(scan_id, include_findings=False)
            if scan and scan.repo_local_path:
                await asyncio.to_thread(remove_clone, scan.repo_local_path)
                await db.update_scan(scan_id, repo_local_path=None)
    elif job.job_type == "fix":
        scan_id = str(payload["scan_id"])
        prev_status = str(payload.get("prev_status") or ScanStatus.DONE.value)
        try:
            await run_fix_pipeline(scan_id)
        except ValueError:
            # Precondition failed (nothing was changed): restore the scan's previous status
            await db.update_scan(scan_id, status=prev_status)
            raise
        except Exception:
            await db.update_scan(scan_id, status=ScanStatus.ERROR, error_message="Auto-fix pipeline failed")
            raise
    else:
        raise ValueError(f"Unknown job type: {job.job_type}")


async def _mark_scan_abandoned(job: db.ClaimedJob) -> None:
    """A job's worker died and it won't be retried: don't leave its scan 'scanning' forever."""
    scan_id = job.payload.get("scan_id")
    if not scan_id:
        return
    message = "The background worker stopped before this job finished. Please run it again."
    with suppress(Exception):
        await db.update_scan(str(scan_id), status=ScanStatus.ERROR, error_message=message)
        await db.emit_event(
            scan_id=str(scan_id),
            event_type=TraceEventType.ERROR,
            stage="worker",
            message=message,
            payload={"job_id": job.id, "job_type": job.job_type},
        )


async def _heartbeat(job_id: str, worker_id: str) -> None:
    """Keep the job's lease alive while it runs (renews every third of the lease)."""
    while True:
        await asyncio.sleep(max(LEASE_SECONDS / 3, 1))
        if not await db.extend_lease(job_id, worker_id, LEASE_SECONDS):
            logger.warning("Lost the lease on job %s; another worker may have taken it over", job_id)
            return


async def run_one_job(worker_id: str) -> bool:
    """Reap abandoned jobs, then claim and run one job. Returns False if the queue was empty."""
    for abandoned in await db.reap_expired_jobs():
        logger.warning("Job %s (%s) abandoned by a stopped worker", abandoned.id, abandoned.job_type)
        await _mark_scan_abandoned(abandoned)

    job = await db.claim_job(worker_id, LEASE_SECONDS)
    if job is None:
        return False

    logger.info("Running job %s (%s), attempt %d/%d", job.id, job.job_type, job.attempts, job.max_attempts)
    heartbeat = asyncio.create_task(_heartbeat(job.id, worker_id))
    try:
        await process_job(job)
    except asyncio.CancelledError:
        # Shutting down mid-job: hand it back so another worker can retry it (if attempts remain)
        await asyncio.shield(db.fail_job(job.id, worker_id, "Worker shut down while running", retry=True))
        raise
    except Exception as exc:  # noqa: BLE001
        logger.exception("Job %s failed", job.id, exc_info=exc)
        await db.fail_job(job.id, worker_id, f"{type(exc).__name__}: {exc}", retry=False)
    else:
        await db.complete_job(job.id, worker_id)
    finally:
        heartbeat.cancel()
        with suppress(asyncio.CancelledError):
            await heartbeat
    return True


async def run_worker(stop: asyncio.Event, worker_id: str | None = None) -> None:
    """Process jobs until `stop` is set."""
    worker_id = worker_id or new_worker_id()
    logger.info("Worker %s started", worker_id)
    while not stop.is_set():
        try:
            ran = await run_one_job(worker_id)
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001 - e.g. database briefly unreachable; keep the worker alive
            logger.exception("Worker loop error", exc_info=exc)
            ran = False
        if not ran:
            with suppress(asyncio.TimeoutError):
                await asyncio.wait_for(stop.wait(), timeout=POLL_INTERVAL_SECONDS)
    logger.info("Worker %s stopped", worker_id)


async def main() -> int:
    if not db.is_postgres():
        logger.error("The worker needs PostgreSQL: set DATABASE_URL. (With SQLite, jobs run inside the API process.)")
        return 1
    await db.init_db()
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        with suppress(NotImplementedError):  # not available on Windows
            loop.add_signal_handler(sig, stop.set)
    try:
        await run_worker(stop)
    finally:
        await db.dispose_engines()
    return 0


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    raise SystemExit(asyncio.run(main()))
