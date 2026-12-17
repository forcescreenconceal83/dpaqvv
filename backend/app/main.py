# free signals: https://194-242-56-10.sslip.io/m/gh
"""FastAPI entrypoint for the QuantumPatch backend.

This module only assembles the application: lifespan, CORS, error handlers and
routers. Endpoints live in `app.api.routers`, shared business logic in `app.services`.

Run with: uvicorn app.main:app

QP_MODE controls whether this process also executes background jobs (PostgreSQL only):
  all  (default) API + an embedded worker: one process is enough for a small install
  api            API only; run workers separately with `python -m app.worker`
"""

from __future__ import annotations

import asyncio
import logging
import os
from contextlib import asynccontextmanager, suppress

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.errors import register_exception_handlers
from app.api.routers import ALL_ROUTERS
from app.body_limit import BodySizeLimitMiddleware
from app.db import dispose_engines, init_db, is_postgres
from app.event_broker import event_broker
from app.security.config import allowed_origins, check_security_config
from app.services.bootstrap import bootstrap_admin_from_env
from app.services.jobs import shutdown_background_tasks
from app.worker import run_worker

logger = logging.getLogger("quantumpatch")

# How long shutdown waits for the embedded worker's current job before handing it back
_WORKER_SHUTDOWN_GRACE_SECONDS = 10.0


def _process_mode() -> str:
    mode = os.getenv("QP_MODE", "all").strip().lower() or "all"
    if mode not in ("all", "api"):
        raise RuntimeError(f"Unsupported QP_MODE={mode!r}: use 'all' or 'api' (workers run via `python -m app.worker`)")
    return mode


@asynccontextmanager
async def lifespan(_app: FastAPI):
    mode = _process_mode()
    check_security_config()  # refuse to start without QP_SECRET_KEY (unless dev mode)
    await init_db()
    await bootstrap_admin_from_env()  # headless installs: QP_ADMIN_EMAIL / QP_ADMIN_PASSWORD

    stop_worker = asyncio.Event()
    worker_task: asyncio.Task | None = None
    if is_postgres() and mode == "all":
        worker_task = asyncio.create_task(run_worker(stop_worker))
        logger.info("Embedded job worker started (QP_MODE=all)")

    yield

    if worker_task is not None:
        stop_worker.set()
        try:
            await asyncio.wait_for(asyncio.shield(worker_task), timeout=_WORKER_SHUTDOWN_GRACE_SECONDS)
        except asyncio.TimeoutError:
            worker_task.cancel()  # the running job is handed back to the queue
            with suppress(asyncio.CancelledError):
                await worker_task
    await shutdown_background_tasks()  # stop in-process tasks before closing their connections
    await event_broker.aclose()
    await dispose_engines()


def create_app() -> FastAPI:
    application = FastAPI(
        title="QuantumPatch API",
        version="1.0.0",
        description="Post-Quantum Cryptography readiness, AI triage, and self-verifying remediation API.",
        lifespan=lifespan,
    )
    application.add_middleware(
        CORSMiddleware,
        allow_origins=allowed_origins(),
        allow_credentials=False,
        allow_methods=["*"],
        allow_headers=["*"],
    )
    application.add_middleware(BodySizeLimitMiddleware)
    register_exception_handlers(application)
    for router in ALL_ROUTERS:
        application.include_router(router)
    return application


app = create_app()
