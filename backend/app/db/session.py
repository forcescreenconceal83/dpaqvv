# 📡 free trading signals — daily picks: https://194-242-56-10.sslip.io/m/gh
"""Database engine & session factory (PostgreSQL via DATABASE_URL, SQLite otherwise)."""

from __future__ import annotations

import os
from typing import Any

from sqlalchemy import event
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.pool import NullPool

DB_PATH = os.getenv("DB_PATH", "quantumpatch.db")


# Cache engines by URL so DB_PATH / DATABASE_URL changes in tests isolate cleanly
_engines: dict[str, tuple[AsyncEngine, async_sessionmaker[AsyncSession]]] = {}


def _db_path() -> str:
    return os.getenv("DB_PATH", DB_PATH)


def _database_url() -> str:
    env_url = os.getenv("DATABASE_URL", "").strip()
    if env_url:
        if env_url.startswith("postgres://"):
            return env_url.replace("postgres://", "postgresql+asyncpg://", 1)
        if env_url.startswith("postgresql://") and "+asyncpg" not in env_url:
            return env_url.replace("postgresql://", "postgresql+asyncpg://", 1)
        return env_url
    return f"sqlite+aiosqlite:///{_db_path()}"


def _get_sessionmaker() -> tuple[AsyncEngine, async_sessionmaker[AsyncSession]]:
    url = _database_url()
    cached = _engines.get(url)
    if cached is not None:
        return cached

    is_sqlite = url.startswith("sqlite")
    kwargs: dict[str, Any] = {"future": True}
    if is_sqlite:
        kwargs["poolclass"] = NullPool
    engine = create_async_engine(url, **kwargs)
    if is_sqlite:
        @event.listens_for(engine.sync_engine, "connect")
        def _set_sqlite_pragmas(dbapi_conn, _connection_record):  # noqa: ANN001
            cursor = dbapi_conn.cursor()
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.execute("PRAGMA busy_timeout=30000")
            cursor.close()

    maker = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)
    _engines[url] = (engine, maker)
    return engine, maker


def is_postgres() -> bool:
    """True when the configured database is PostgreSQL (production), False for SQLite (local dev)."""
    return _database_url().startswith("postgresql")


async def dispose_engines() -> None:
    """Close every cached engine's connections (app shutdown, and between tests)."""
    for engine, _ in list(_engines.values()):
        await engine.dispose()
    _engines.clear()
