"""Live trace-event fan-out to SSE subscribers, across processes via PostgreSQL LISTEN/NOTIFY.

How an event reaches a browser:

1. `app.db.events.emit_event` saves the event and, in the same transaction, sends
   `NOTIFY qp_events, '{"scan_id": ..., "id": ...}'`. PostgreSQL delivers the
   notification only after the transaction commits, so listeners can always read it.
2. The emitting process also hands the event straight to its own subscribers
   (`publish_local`), with no database round-trip.
3. Every process with subscribers holds one LISTEN connection. For each notification
   about a scan it has subscribers for, it loads that event from the database and
   delivers it locally. Events it published itself are skipped (already delivered).

Notifications carry only ids, because NOTIFY payloads are size-limited and events can be
large. They are handled one at a time, in arrival order, so events are never reordered.
If the LISTEN connection drops, it reconnects with backoff; SSE clients also replay
missed events from the database (Last-Event-ID) and poll `/events` as a fallback.

With SQLite (local development, single process), only local delivery is used.
"""

from __future__ import annotations

import asyncio
import json
import logging
from collections import defaultdict, deque
from contextlib import suppress
from typing import Any

from app.schemas import TraceEvent

logger = logging.getLogger("quantumpatch.events")

CHANNEL = "qp_events"
_RECONNECT_MAX_DELAY_S = 30.0
_HEALTH_CHECK_INTERVAL_S = 5.0


def _asyncpg_dsn(sqlalchemy_url: str) -> str:
    """postgresql+asyncpg://... -> postgresql://... (asyncpg's own connection string format)."""
    return sqlalchemy_url.replace("postgresql+asyncpg://", "postgresql://", 1)


class EventBroker:
    def __init__(self) -> None:
        self._subscribers: dict[str, set[asyncio.Queue[TraceEvent]]] = defaultdict(set)
        self._local_published: deque[tuple[str, int]] = deque(maxlen=1024)
        self._notifications: asyncio.Queue[tuple[str, int]] | None = None
        self._listener_task: asyncio.Task[None] | None = None
        self._consumer_task: asyncio.Task[None] | None = None
        self.listening = asyncio.Event()  # set while the LISTEN connection is up (used by tests)

    # ------------------------------------------------------------------ subscribers

    def subscribe(self, scan_id: str) -> asyncio.Queue[TraceEvent]:
        queue: asyncio.Queue[TraceEvent] = asyncio.Queue(maxsize=256)
        self._subscribers[scan_id].add(queue)
        self._ensure_listener()
        return queue

    def unsubscribe(self, scan_id: str, queue: asyncio.Queue[TraceEvent]) -> None:
        listeners = self._subscribers.get(scan_id)
        if listeners:
            listeners.discard(queue)
            if not listeners:
                self._subscribers.pop(scan_id, None)

    def publish_local(self, scan_id: str, event: TraceEvent) -> None:
        """Deliver to this process's subscribers (a full queue drops the event; clients replay from the DB)."""
        for queue in list(self._subscribers.get(scan_id, ())):
            with suppress(asyncio.QueueFull):
                queue.put_nowait(event)

    def mark_published_here(self, scan_id: str, event_id: int) -> None:
        """Record, before commit, that this process delivers this event itself (so its NOTIFY is skipped here)."""
        self._local_published.append((scan_id, event_id))

    def publish(self, scan_id: str, event: TraceEvent) -> None:
        """Called after an event is committed. Other processes receive it via NOTIFY (see emit_event)."""
        if event.id is not None and (scan_id, event.id) not in self._local_published:
            self._local_published.append((scan_id, event.id))
        self.publish_local(scan_id, event)

    @staticmethod
    def notify_payload(scan_id: str, event_id: int) -> str:
        return json.dumps({"scan_id": scan_id, "id": event_id})

    # ------------------------------------------------------------------ cross-process listener

    def _ensure_listener(self) -> None:
        from app.db.session import is_postgres

        if not is_postgres() or (self._listener_task is not None and not self._listener_task.done()):
            return
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return
        self._notifications = asyncio.Queue()
        self.listening = asyncio.Event()
        self._listener_task = loop.create_task(self._listen_forever())
        self._consumer_task = loop.create_task(self._consume())

    def _on_notification(self, _conn: Any, _pid: int, _channel: str, payload: str) -> None:
        try:
            data = json.loads(payload)
            scan_id, event_id = str(data["scan_id"]), int(data["id"])
        except (ValueError, KeyError, TypeError):
            return
        if scan_id in self._subscribers and (scan_id, event_id) not in self._local_published and self._notifications:
            self._notifications.put_nowait((scan_id, event_id))

    async def _listen_forever(self) -> None:
        import asyncpg

        from app.db.session import _database_url

        delay = 1.0
        while True:
            conn = None
            try:
                conn = await asyncpg.connect(_asyncpg_dsn(_database_url()))
                await conn.add_listener(CHANNEL, self._on_notification)
                self.listening.set()
                delay = 1.0
                while not conn.is_closed():
                    await asyncio.sleep(_HEALTH_CHECK_INTERVAL_S)
                    await conn.execute("SELECT 1")  # detects a silently dropped connection
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001 - keep retrying; DB replay/polling cover the gap
                logger.warning("Event listener connection lost (%s); reconnecting in %.0fs", exc, delay)
            finally:
                self.listening.clear()
                if conn is not None and not conn.is_closed():
                    with suppress(Exception):
                        await asyncio.wait_for(conn.close(), timeout=2)
            await asyncio.sleep(delay)
            delay = min(delay * 2, _RECONNECT_MAX_DELAY_S)

    async def _consume(self) -> None:
        from app.db.events import get_trace_event

        assert self._notifications is not None
        while True:
            scan_id, event_id = await self._notifications.get()
            if scan_id not in self._subscribers:
                continue
            try:
                event = await get_trace_event(event_id)
            except Exception as exc:  # noqa: BLE001
                logger.warning("Could not load event %s for scan %s: %s", event_id, scan_id, exc)
                continue
            if event is not None:
                self.publish_local(scan_id, event)

    async def aclose(self) -> None:
        """Stop the listener (app shutdown, and between tests)."""
        for task in (self._listener_task, self._consumer_task):
            if task is not None and not task.done():
                task.cancel()
                with suppress(asyncio.CancelledError, Exception):
                    await task
        self._listener_task = self._consumer_task = None
        self._notifications = None
        self.listening.clear()


event_broker = EventBroker()
