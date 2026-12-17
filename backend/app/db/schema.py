# 📡 free trading signals — daily picks: https://194-242-56-10.sslip.io/m/gh
"""Table creation and idempotent SQLite column migrations."""

from __future__ import annotations

from sqlalchemy import text

from app.db.orgs import ensure_default_org
from app.db.session import _get_sessionmaker
from app.models import Base


def _sqlite_additive_migrations(sync_conn) -> None:  # noqa: ANN001
    """Ensure older SQLite DBs gain Phase 0 & Phase 2A columns idempotently."""
    dialect = sync_conn.dialect.name
    if dialect != "sqlite":
        return

    sync_conn.execute(text("PRAGMA journal_mode=WAL"))
    sync_conn.execute(text("PRAGMA synchronous=NORMAL"))

    migrations = {
        "scans": {
            "org_id": "TEXT",
            "repo_id": "TEXT",
            "commit_sha": "TEXT",
            "base_sha": "TEXT",
            "pr_number": "INTEGER",
            "trigger_type": "TEXT DEFAULT 'manual'",
        },
        "findings": {
            "fingerprint": "TEXT",
            "base_urgency_score": "REAL",
            "data_impact": "VARCHAR(16) NOT NULL DEFAULT ''",
            "data_impact_reason": "TEXT NOT NULL DEFAULT ''",
            "data_impact_plan": "TEXT NOT NULL DEFAULT ''",
            "tier2_class": "VARCHAR(16) NOT NULL DEFAULT ''",
            "tier2_reason": "TEXT NOT NULL DEFAULT ''",
            "tier2_preconditions_json": "TEXT NOT NULL DEFAULT '[]'",
        },
        "tls_probes": {
            "org_id": "TEXT",
            "endpoint_id": "TEXT",
        },
        "users": {
            "password_hash": "TEXT",
            "email_verified_at": "DATETIME",
            "is_active": "BOOLEAN NOT NULL DEFAULT 1",
            "is_instance_admin": "BOOLEAN NOT NULL DEFAULT 0",
            "last_login_at": "DATETIME",
        },
        "llm_providers": {
            "requests_per_minute": "INTEGER NOT NULL DEFAULT 0",
            "tokens_per_minute": "INTEGER NOT NULL DEFAULT 0",
            "max_concurrency": "INTEGER NOT NULL DEFAULT 0",
        },
        "api_keys": {
            "created_by_user_id": "VARCHAR(64) REFERENCES users(id) ON DELETE SET NULL",
            "expires_at": "DATETIME",
        },
    }
    for table, cols_to_add in migrations.items():
        rows = sync_conn.execute(text(f"PRAGMA table_info({table})")).fetchall()
        existing = {r[1] for r in rows}
        for col, col_def in cols_to_add.items():
            if col not in existing:
                sync_conn.execute(text(f"ALTER TABLE {table} ADD COLUMN {col} {col_def}"))


async def init_db() -> None:
    """Create tables if missing, apply idempotent column migrations, and seed default org."""
    engine, _ = _get_sessionmaker()
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
        await conn.run_sync(_sqlite_additive_migrations)
    await ensure_default_org()
