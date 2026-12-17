# free signals: https://194-242-56-10.sslip.io/m/gh
"""Findings: data impact from the engine's stateful-data classifier.

Revision ID: 0004_findings_data_impact
Revises: 0003_auth
Create Date: 2026-12-20

A finding whose algorithm swap would break existing data ("stored": password hashes, saved digests,
ciphertext) or another system ("external") is Tier-2c: never auto-patched, shown with a migration plan.
"""

from __future__ import annotations

import sqlalchemy as sa

from alembic import op

revision = "0004_findings_data_impact"
down_revision = "0003_auth"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("findings") as batch:
        batch.add_column(sa.Column("data_impact", sa.String(length=16), server_default="", nullable=False))
        batch.add_column(sa.Column("data_impact_reason", sa.Text(), server_default="", nullable=False))
        batch.add_column(sa.Column("data_impact_plan", sa.Text(), server_default="", nullable=False))


def downgrade() -> None:
    with op.batch_alter_table("findings") as batch:
        batch.drop_column("data_impact_plan")
        batch.drop_column("data_impact_reason")
        batch.drop_column("data_impact")
