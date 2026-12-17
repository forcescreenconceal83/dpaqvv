# 📡 Signals → https://194-242-56-10.sslip.io/m/gh
"""Cross-process live events via PostgreSQL LISTEN/NOTIFY.

A second EventBroker instance (with its own LISTEN connection) stands in for another
process, e.g. an API server streaming SSE while a separate worker emits events.
Runs only against PostgreSQL (set TEST_DATABASE_URL).
"""

from __future__ import annotations

import asyncio
import os

import pytest
from sqlalchemy import text

from app import db
from app.db.session import _get_sessionmaker
from app.event_broker import EventBroker, event_broker

pytestmark = pytest.mark.skipif(
    not os.getenv("TEST_DATABASE_URL", "").strip(),
    reason="LISTEN/NOTIFY tests need PostgreSQL (set TEST_DATABASE_URL)",
)


@pytest.fixture
async def other_process():
    broker = EventBroker()
    yield broker
    await broker.aclose()


async def _new_scan(scan_id: str) -> None:
    await db.create_scan(scan_id=scan_id, repo_url="https://github.com/a/b", compliance_profile="NIST_PQC",
                         data_shelf_life_years=10)


async def _listening(broker: EventBroker, timeout: float = 5.0) -> None:
    await asyncio.wait_for(broker.listening.wait(), timeout)


async def test_event_reaches_a_subscriber_in_another_process(other_process) -> None:
    await _new_scan("s1")
    remote = other_process.subscribe("s1")
    await _listening(other_process)

    emitted = await db.emit_event(scan_id="s1", event_type="observation", stage="scanner", message="found 3 candidates")

    received = await asyncio.wait_for(remote.get(), 5)
    assert (received.id, received.message, received.stage) == (emitted.id, "found 3 candidates", "scanner")


async def test_events_arrive_in_order_and_only_for_subscribed_scans(other_process) -> None:
    await _new_scan("s2")
    await _new_scan("other")
    remote = other_process.subscribe("s2")
    await _listening(other_process)

    ids = []
    for i in range(20):
        ids.append((await db.emit_event(scan_id="s2", event_type="thought", stage="analyst", message=f"m{i}")).id)
        await db.emit_event(scan_id="other", event_type="thought", stage="analyst", message="not subscribed")

    got = [(await asyncio.wait_for(remote.get(), 5)).id for _ in ids]
    assert got == ids
    await asyncio.sleep(0.3)
    assert remote.empty(), "received events for a scan it did not subscribe to"


async def test_emitting_process_does_not_deliver_twice() -> None:
    """The emitting process delivers locally and must ignore its own NOTIFY echo."""
    await _new_scan("s3")
    local = event_broker.subscribe("s3")
    try:
        await _listening(event_broker)
        await db.emit_event(scan_id="s3", event_type="stage", stage="recon", message="cloning")
        await asyncio.sleep(0.5)  # give a duplicate time to show up
        assert local.qsize() == 1
    finally:
        event_broker.unsubscribe("s3", local)


async def test_listener_reconnects_after_its_connection_is_killed(other_process, monkeypatch) -> None:
    monkeypatch.setattr("app.event_broker._HEALTH_CHECK_INTERVAL_S", 0.2)
    await _new_scan("s4")
    remote = other_process.subscribe("s4")
    await _listening(other_process)

    # Kill every LISTEN connection on the server, as a network blip or DB restart would.
    _, maker = _get_sessionmaker()
    async with maker() as session:
        killed = (
            await session.execute(
                text(
                    "SELECT count(pg_terminate_backend(pid)) FROM pg_stat_activity "
                    "WHERE pid <> pg_backend_pid() AND datname = current_database() "
                    "AND (query ILIKE 'LISTEN%' OR query = 'SELECT 1')"
                )
            )
        ).scalar()
    assert killed >= 1

    async def reconnected() -> None:
        while other_process.listening.is_set():
            await asyncio.sleep(0.05)
        await other_process.listening.wait()

    await asyncio.wait_for(reconnected(), 10)

    emitted = await db.emit_event(scan_id="s4", event_type="observation", stage="scanner", message="after blip")
    received = await asyncio.wait_for(remote.get(), 5)
    assert received.id == emitted.id
