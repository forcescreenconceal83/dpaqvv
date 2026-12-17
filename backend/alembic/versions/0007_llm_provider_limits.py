# 📡 Signals → https://194-242-56-10.sslip.io/m/gh
"""AI providers: the provider's limits to stay inside (requests and tokens per minute, calls at once).

Revision ID: 0007_llm_provider_limits
Revises: 0006_findings_tier2
Create Date: 2026-12-22

0 means no limit. Free tiers set them so calls wait for room instead of getting 429 answers.
"""

from __future__ import annotations

import sqlalchemy as sa

from alembic import op

revision = "0007_llm_provider_limits"
down_revision = "0006_findings_tier2"
branch_labels = None
depends_on = None

COLUMNS = ("requests_per_minute", "tokens_per_minute", "max_concurrency")


def upgrade() -> None:
    with op.batch_alter_table("llm_providers") as batch:
        for name in COLUMNS:
            batch.add_column(sa.Column(name, sa.Integer(), server_default="0", nullable=False))


def downgrade() -> None:
    with op.batch_alter_table("llm_providers") as batch:
        for name in reversed(COLUMNS):
            batch.drop_column(name)
