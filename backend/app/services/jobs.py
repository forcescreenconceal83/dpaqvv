# free signals: https://194-242-56-10.sslip.io/m/gh
"""Background job dispatch for scan and fix pipelines.

With PostgreSQL, jobs are written to the `jobs` table and executed by workers
(`app.worker`), either embedded in the API process (QP_MODE=all, the default) or
running as separate processes (`python -m app.worker`).

With SQLite (local development only), jobs run as in-process asyncio tasks.
"""

from __future__ import annotations

import asyncio
import logging
from typing import Any

from app import db
from app.graphs import run_fix_pipeline, run_scan_pipeline
from app.schemas import ScanStatus

logger = logging.getLogger("quantumpatch")

# A crashed scan is safe to run again from scratch, so it gets a few attempts.
# A crashed fix may have left the working tree half-patched, so it is never retried
# automatically; the scan is marked as errored and the user can start a new fix.
SCAN_MAX_ATTEMPTS = 3
FIX_MAX_ATTEMPTS = 1

# Keep strong references to background tasks so Python GC never cancels them
_background_tasks: set[asyncio.Task] = set()

# Scan ids with a fix pipeline currently running in this process (double-run guard, SQLite mode)
_fixing_scans: set[str] = set()


def track_task(coro) -> asyncio.Task:  # noqa: ANN001
    task = asyncio.create_task(coro)
    _background_tasks.add(task)
    task.add_done_callback(_background_tasks.discard)
    return task


async def shutdown_background_tasks(timeout: float = 5.0) -> None:
    """Cancel in-process tasks and wait (briefly) until they have actually stopped."""
    tasks = [t for t in _background_tasks if not t.done()]
    for task in tasks:
        task.cancel()
    if tasks:
        await asyncio.wait(tasks, timeout=timeout)


def is_fix_running(scan_id: str) -> bool:
    return scan_id in _fixing_scans


async def dispatch_scan(
    scan_id: str,
    repo_url: str,
    compliance_profile: Any,
    data_shelf_life_years: Any,
) -> None:
    """Run Graph 1 (Scan & Plan) via the job queue (PostgreSQL) or in-process (SQLite)."""
    if db.is_postgres():
        await db.enqueue_job(
            "scan",
            {
                "scan_id": scan_id,
                "repo_url": repo_url,
                "compliance_profile": compliance_profile,
                "data_shelf_life_years": data_shelf_life_years,
            },
            max_attempts=SCAN_MAX_ATTEMPTS,
        )
        return
    track_task(
        run_scan_pipeline(
            scan_id=scan_id,
            repo_url=repo_url,
            compliance_profile=compliance_profile,
            data_shelf_life_years=data_shelf_life_years,
        )
    )


async def _run_fix_background(scan_id: str, prev_status: ScanStatus | str) -> None:
    """Execute Graph 2 in-process (SQLite mode) with double-run lock and clean error recovery."""
    try:
        await run_fix_pipeline(scan_id)
    except ValueError as exc:
        logger.warning("Fix precondition failed for scan %s: %s", scan_id, exc)
        await db.update_scan(scan_id, status=prev_status)
    except Exception as exc:
        logger.exception("Fix pipeline failed for scan %s", scan_id, exc_info=exc)
        await db.update_scan(scan_id, status=ScanStatus.ERROR, error_message="Auto-fix pipeline failed")
    finally:
        _fixing_scans.discard(scan_id)


async def dispatch_fix(scan_id: str, prev_status: ScanStatus | str) -> None:
    """Run Graph 2 (Remediate & Self-Verify) via the job queue (PostgreSQL) or in-process (SQLite)."""
    if db.is_postgres():
        await db.enqueue_job(
            "fix",
            {"scan_id": scan_id, "prev_status": getattr(prev_status, "value", str(prev_status))},
            max_attempts=FIX_MAX_ATTEMPTS,
        )
        return
    _fixing_scans.add(scan_id)
    track_task(_run_fix_background(scan_id, prev_status))
