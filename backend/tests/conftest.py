# 📡 free trading signals — daily picks: https://194-242-56-10.sslip.io/m/gh
"""Shared pytest fixtures: isolated database, offline LLM mode, rate limiter reset.

Tests run on a temporary SQLite file by default. Set TEST_DATABASE_URL to also run them
against PostgreSQL, e.g.:

    TEST_DATABASE_URL=postgresql+asyncpg://qp:qp@localhost:5433/qp pytest

Every test then starts from an empty schema (all tables dropped and recreated).
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

# Ensure deterministic offline mode before importing app modules that load .env
for _var in ("LLM_API_KEYS", "LLM_API_KEY", "LLM_FALLBACK_API_KEYS", "LLM_FALLBACK_API_KEY",
             # never real GitHub credentials in tests (the engine's load_dotenv() can pick up a .env)
             "GITHUB_APP_ID", "GITHUB_APP_PRIVATE_KEY", "GITHUB_BOT_TOKEN", "GITHUB_WEBHOOK_SECRET"):
    os.environ[_var] = " "


TEST_DATABASE_URL = os.getenv("TEST_DATABASE_URL", "").strip()


@pytest.fixture(autouse=True)
def isolated_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    db_file = tmp_path / "test_quantumpatch.db"
    clone_root = tmp_path / "tmp_repos"
    clone_root.mkdir(parents=True, exist_ok=True)

    monkeypatch.setenv("DB_PATH", str(db_file))
    if TEST_DATABASE_URL:
        monkeypatch.setenv("DATABASE_URL", TEST_DATABASE_URL)
    else:
        monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.setenv("QP_SANDBOX", "off")  # no real containers in unit tests (tests/test_sandbox_verifier.py fakes it)
    monkeypatch.setenv("CLONE_ROOT", str(clone_root))
    monkeypatch.setenv("TMP_REPOS_DIR", str(clone_root))
    monkeypatch.setenv("LLM_API_KEYS", " ")
    monkeypatch.setenv("LLM_API_KEY", " ")
    monkeypatch.setenv("LLM_FALLBACK_API_KEYS", " ")
    monkeypatch.setenv("LLM_FALLBACK_API_KEY", " ")
    monkeypatch.setenv("RATE_LIMIT_ENABLED", "true")
    # Most tests exercise features, not sign-in, so they run in dev mode (anonymous admin).
    # Auth tests turn it off with monkeypatch.setenv("QP_DEV_MODE", "false").
    monkeypatch.setenv("QP_DEV_MODE", "true")
    monkeypatch.setenv("QP_SECRET_KEY", "test-secret-key-0123456789abcdef0123456789")
    # Settings from a developer's own backend/.env must not change test results
    for var in ("AUTH_REQUIRED", "AUTH_JWT_SECRET", "QP_SIGNUP_MODE", "QP_ADMIN_EMAIL", "QP_ADMIN_PASSWORD",
                "QP_PUBLIC_URL", "QP_COOKIE_SECURE", "SMTP_HOST", "SMTP_FROM", "GITHUB_OAUTH_CLIENT_ID",
                "GITHUB_OAUTH_CLIENT_SECRET", "GITHUB_OAUTH_REDIRECT_URL"):
        monkeypatch.delenv(var, raising=False)

    from app.rate_limit import rate_limiter

    rate_limiter.reset()
    yield
    rate_limiter.reset()


@pytest.fixture(autouse=True)
async def fresh_database(isolated_env):
    """Give each test an empty PostgreSQL schema; close pooled connections afterwards."""
    from app.db.session import _get_sessionmaker, dispose_engines
    from app.models import Base

    if TEST_DATABASE_URL:
        engine, _ = _get_sessionmaker()
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.drop_all)
            await conn.run_sync(Base.metadata.create_all)
    yield
    from app.event_broker import event_broker

    await event_broker.aclose()
    await dispose_engines()
