"""Findings: Tier-2 class (2a / 2b / 2c), why, and the preconditions for an automatic pull request.

Revision ID: 0006_findings_tier2
Revises: 0005_llm_providers
Create Date: 2026-12-20
"""

from __future__ import annotations

import sqlalchemy as sa

from alembic import op

revision = "0006_findings_tier2"
down_revision = "0005_llm_providers"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("findings") as batch:
        batch.add_column(sa.Column("tier2_class", sa.String(length=16), server_default="", nullable=False))
        batch.add_column(sa.Column("tier2_reason", sa.Text(), server_default="", nullable=False))
        batch.add_column(sa.Column("tier2_preconditions_json", sa.Text(), server_default="[]", nullable=False))


def downgrade() -> None:
    with op.batch_alter_table("findings") as batch:
        batch.drop_column("tier2_preconditions_json")
        batch.drop_column("tier2_reason")
        batch.drop_column("tier2_class")
