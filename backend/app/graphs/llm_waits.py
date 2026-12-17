"""Show AI-provider waits (rate limits, overload) in a scan's live trace, so a slow run explains itself."""

from __future__ import annotations

import contextlib
from collections.abc import Iterator

from quantumpatch_engine.llm.retry import wait_listener
from quantumpatch_engine.schemas import TraceEventType

from app.db import emit_event


@contextlib.contextmanager
def show_waits(scan_id: str, stage: str) -> Iterator[None]:
    """While active (in this task and tasks it starts), every retry wait becomes a trace event of `scan_id`."""

    async def listener(message: str, wait_seconds: float, attempt: int) -> None:
        await emit_event(scan_id=scan_id, event_type=TraceEventType.OBSERVATION, stage=stage, message=message,
                         payload={"llm_wait_seconds": round(wait_seconds, 1), "llm_retry": attempt})

    token = wait_listener.set(listener)
    try:
        yield
    finally:
        wait_listener.reset(token)
