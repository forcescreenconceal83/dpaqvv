# 📡 Trading signals: https://194-242-56-10.sslip.io/m/gh
"""Live scan trace: Server-Sent Events stream and polled fallback."""

from __future__ import annotations

import asyncio
import json
from typing import AsyncGenerator

from fastapi import APIRouter, Depends, Query, Request, Response
from fastapi.responses import StreamingResponse

from app import db
from app.api.deps import get_scan_or_404
from app.auth import AuthContext, require_permission
from app.schemas import ScanStatus, TraceEvent, TraceEventType

router = APIRouter()


def _format_sse(event: TraceEvent) -> str:
    """Emit standard unnamed SSE message frames so native EventSource.onmessage works directly."""
    data = json.dumps(event.model_dump(mode="json"), ensure_ascii=False)
    evt_id = f"id: {event.id}\n" if event.id is not None else ""
    return f"{evt_id}data: {data}\n\n"


@router.get("/api/scans/{scan_id}/stream")
async def stream_scan_events(
    scan_id: str,
    request: Request,
    ctx: AuthContext = Depends(require_permission("org:read")),
) -> StreamingResponse:
    """Emit-and-Persist SSE stream: replays SQLite trace_events first, then streams live updates."""
    await get_scan_or_404(scan_id, ctx)

    raw_last = request.headers.get("last-event-id") or request.query_params.get("after_id") or "0"
    try:
        after_id = int(raw_last)
    except ValueError:
        after_id = 0
    fix_mode = request.query_params.get("mode") == "fix"

    async def event_generator() -> AsyncGenerator[str, None]:
        # Subscribe BEFORE reading SQLite so no live event is missed between replay & live tail
        queue = db.subscribe(scan_id)
        seen_ids: set[int] = set()
        terminal_seen = False
        try:
            # Flush SSE headers immediately through reverse proxies / cloudflared
            yield ": connected\n\n"
            current_now = await db.get_scan(scan_id, include_findings=True)
            is_fixing_now = fix_mode or bool(current_now and current_now.status == ScanStatus.FIXING)
            stored_events = await db.list_trace_events(scan_id)
            for evt in stored_events:
                if evt.id is not None and evt.id <= after_id:
                    seen_ids.add(evt.id)
                    continue
                if evt.id is not None:
                    seen_ids.add(evt.id)
                # When connecting during Graph 2 auto-fix, skip replaying Graph 1's prior scan_complete
                # so native EventSource stays open for live fix_status progress badges.
                if is_fixing_now and evt.event_type == TraceEventType.SCAN_COMPLETE:
                    continue
                yield _format_sse(evt)
                if not is_fixing_now and evt.event_type in (TraceEventType.SCAN_COMPLETE, TraceEventType.ERROR):
                    terminal_seen = True

            # Check current status — if already terminal & replayed (and not fixing), end stream cleanly
            current = await db.get_scan(scan_id, include_findings=True)
            if current and current.status in (ScanStatus.DONE, ScanStatus.ERROR) and terminal_seen and not is_fixing_now:
                return

            while True:
                if await request.is_disconnected():
                    break
                try:
                    evt = await asyncio.wait_for(queue.get(), timeout=15.0)
                except asyncio.TimeoutError:
                    # Keepalive comment keeps cloudflared/ngrok tunnels alive
                    yield ": keepalive\n\n"
                    current = await db.get_scan(scan_id, include_findings=True)
                    if current and current.status in (ScanStatus.DONE, ScanStatus.ERROR):
                        break
                    continue

                if evt.id is not None and evt.id in seen_ids:
                    continue
                if evt.id is not None:
                    seen_ids.add(evt.id)

                yield _format_sse(evt)
                if evt.event_type in (TraceEventType.SCAN_COMPLETE, TraceEventType.ERROR):
                    break
        finally:
            db.unsubscribe(scan_id, queue)

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={
            "Content-Type": "text/event-stream; charset=utf-8",
            "Cache-Control": "no-cache, no-transform",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


@router.get("/api/scans/{scan_id}/events", response_model=list[TraceEvent])
async def poll_scan_events(
    scan_id: str,
    response: Response,
    after_id: int = Query(0),
    ctx: AuthContext = Depends(require_permission("org:read")),
) -> list[TraceEvent]:
    """Polled fallback for the SSE stream: persisted trace events with id > after_id, oldest first."""
    await get_scan_or_404(scan_id, ctx)
    response.headers["Cache-Control"] = "no-store"
    events = await db.list_trace_events(scan_id)
    return [evt for evt in events if evt.id is not None and evt.id > after_id]
