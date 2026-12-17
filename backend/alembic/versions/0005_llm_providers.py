# 📡 Signals → https://194-242-56-10.sslip.io/m/gh
"""Bring your own AI key: per-organization providers (encrypted keys) and a usage ledger.

Revision ID: 0005_llm_providers
Revises: 0004_findings_data_impact
Create Date: 2026-12-20

llm_providers holds an organization's primary and fallback OpenAI-compatible providers; the API key is
encrypted with QP_MASTER_KEY (app/security/secretbox.py). llm_usage records what AI calls cost, so the
monthly budget covers scans, fixes, questions and refinements alike.
"""

from __future__ import annotations

import sqlalchemy as sa

from alembic import op

revision = "0005_llm_providers"
down_revision = "0004_findings_data_impact"
branch_labels = None
depends_on = None

TZ = sa.DateTime(timezone=True)


def upgrade() -> None:
    op.create_table(
        "llm_providers",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("org_id", sa.String(64), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("role", sa.String(16), nullable=False),
        sa.Column("preset", sa.String(32), nullable=False),
        sa.Column("label", sa.String(120), nullable=False),
        sa.Column("base_url", sa.Text(), nullable=False),
        sa.Column("encrypted_key", sa.Text(), nullable=False),
        sa.Column("key_last4", sa.String(8), nullable=False),
        sa.Column("fast_model", sa.String(200), nullable=False),
        sa.Column("strong_model", sa.String(200), nullable=False),
        sa.Column("fast_input_cost_per_1m", sa.Float(), nullable=False),
        sa.Column("fast_output_cost_per_1m", sa.Float(), nullable=False),
        sa.Column("strong_input_cost_per_1m", sa.Float(), nullable=False),
        sa.Column("strong_output_cost_per_1m", sa.Float(), nullable=False),
        sa.Column("last_tested_at", TZ, nullable=True),
        sa.Column("last_test_ok", sa.Boolean(), nullable=True),
        sa.Column("last_test_message", sa.Text(), nullable=True),
        sa.Column("created_by_user_id", sa.String(64), sa.ForeignKey("users.id", ondelete="SET NULL"),
                  nullable=True),
        sa.Column("created_at", TZ, nullable=False),
        sa.Column("updated_at", TZ, nullable=False),
    )
    op.create_index("ix_llm_providers_org_id", "llm_providers", ["org_id"])
    op.create_index("uq_llm_providers_org_role", "llm_providers", ["org_id", "role"], unique=True)

    op.create_table(
        "llm_usage",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("org_id", sa.String(64), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("scan_id", sa.String(64), nullable=True),
        sa.Column("source", sa.String(16), nullable=False),
        sa.Column("purpose", sa.String(32), nullable=False),
        sa.Column("cost_usd", sa.Float(), nullable=False),
        sa.Column("created_at", TZ, nullable=False),
    )
    op.create_index("ix_llm_usage_org_created", "llm_usage", ["org_id", "created_at"])


def downgrade() -> None:
    op.drop_index("ix_llm_usage_org_created", table_name="llm_usage")
    op.drop_table("llm_usage")
    op.drop_index("uq_llm_providers_org_role", table_name="llm_providers")
    op.drop_index("ix_llm_providers_org_id", table_name="llm_providers")
    op.drop_table("llm_providers")
