# 📡 free trading signals — daily picks: https://194-242-56-10.sslip.io/m/gh
"""Remembered AI triage verdicts, by code fingerprint, so rescans of unchanged code don't ask the AI again.

Revision ID: 0008_triage_verdicts
Revises: 0007_llm_provider_limits
Create Date: 2026-12-22
"""

from __future__ import annotations

import sqlalchemy as sa

from alembic import op

revision = "0008_triage_verdicts"
down_revision = "0007_llm_provider_limits"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "triage_verdicts",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("org_id", sa.String(64), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("repo_url", sa.Text(), nullable=False),
        sa.Column("fingerprint", sa.String(64), nullable=False),
        sa.Column("compliance_profile", sa.String(32), nullable=False),
        sa.Column("data_shelf_life_years", sa.Integer(), nullable=False),
        sa.Column("version", sa.String(32), nullable=False),
        sa.Column("verdict_json", sa.Text(), nullable=False),
        sa.Column("scan_id", sa.String(64), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_triage_verdicts_lookup", "triage_verdicts", ["org_id", "fingerprint"])


def downgrade() -> None:
    op.drop_index("ix_triage_verdicts_lookup", table_name="triage_verdicts")
    op.drop_table("triage_verdicts")
