# 📡 Trading signals: https://194-242-56-10.sslip.io/m/gh
"""Postgres job queue table, plus aligning indexes with the models.

Revision ID: 0002_jobs_queue
Revises: 0001_initial_saas
Create Date: 2026-12-18

- Adds the `jobs` table used by the PostgreSQL job queue (app/db/jobs.py).
- Brings the schema in line with app/models.py: 0001 was missing the foreign-key
  lookup indexes the models declare, and enforced three unique columns with
  constraints instead of the unique indexes the models declare.
  Uniqueness is never lost: `slug` and `key_hash` already have unique indexes from
  0001, and the unique index on `users.email` is created before its constraint is dropped.
  The constraint drops run on PostgreSQL only: SQLite (local dev) cannot drop
  constraints in place, and keeping them there is harmless.
"""

from __future__ import annotations

import sqlalchemy as sa

from alembic import op

revision = "0002_jobs_queue"
down_revision = "0001_initial_saas"
branch_labels = None
depends_on = None

# (index name, table, columns) for plain lookup indexes declared in the models
_LOOKUP_INDEXES = [
    ("ix_api_keys_org_id", "api_keys", ["org_id"]),
    ("ix_findings_fingerprint", "findings", ["fingerprint"]),
    ("ix_memberships_org_id", "memberships", ["org_id"]),
    ("ix_memberships_user_id", "memberships", ["user_id"]),
    ("ix_repositories_org_id", "repositories", ["org_id"]),
    ("ix_scans_repo_id", "scans", ["repo_id"]),
    ("ix_suppressions_fingerprint", "suppressions", ["fingerprint"]),
    ("ix_suppressions_org_id", "suppressions", ["org_id"]),
    ("ix_suppressions_repo_id", "suppressions", ["repo_id"]),
    ("ix_tls_endpoints_org_id", "tls_endpoints", ["org_id"]),
    ("ix_tls_probes_endpoint_id", "tls_probes", ["endpoint_id"]),
    ("ix_tls_probes_org_id", "tls_probes", ["org_id"]),
    ("ix_trace_events_scan_id", "trace_events", ["scan_id"]),
    ("ix_vcs_installations_org_id", "vcs_installations", ["org_id"]),
]


def _is_postgres() -> bool:
    return op.get_bind().dialect.name == "postgresql"


def upgrade() -> None:
    op.create_table(
        "jobs",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("job_type", sa.String(32), nullable=False),
        sa.Column("payload_json", sa.Text(), nullable=False),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("attempts", sa.Integer(), nullable=False),
        sa.Column("max_attempts", sa.Integer(), nullable=False),
        sa.Column("run_after", sa.DateTime(timezone=True), nullable=False),
        sa.Column("locked_by", sa.String(128), nullable=True),
        sa.Column("locked_until", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_error", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("idx_jobs_status_run_after", "jobs", ["status", "run_after"])

    for name, table, columns in _LOOKUP_INDEXES:
        op.create_index(name, table, columns)

    # Unique columns: keep exactly one unique index each (as the models declare).
    op.create_index("ix_users_email", "users", ["email"], unique=True)
    if _is_postgres():
        op.drop_constraint("users_email_key", "users", type_="unique")
        op.drop_constraint("organizations_slug_key", "organizations", type_="unique")  # ix_organizations_slug remains
        op.drop_constraint("api_keys_key_hash_key", "api_keys", type_="unique")  # ix_api_keys_key_hash remains


def downgrade() -> None:
    if _is_postgres():
        op.create_unique_constraint("api_keys_key_hash_key", "api_keys", ["key_hash"])
        op.create_unique_constraint("organizations_slug_key", "organizations", ["slug"])
        op.create_unique_constraint("users_email_key", "users", ["email"])
    op.drop_index("ix_users_email", table_name="users")

    for name, table, _columns in reversed(_LOOKUP_INDEXES):
        op.drop_index(name, table_name=table)

    op.drop_index("idx_jobs_status_run_after", table_name="jobs")
    op.drop_table("jobs")
