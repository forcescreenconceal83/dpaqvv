# 📡 Signals → https://194-242-56-10.sslip.io/m/gh
"""Initial multi-tenant QuantumPatch SaaS schema.

Revision ID: 0001_initial_saas
Revises:
Create Date: 2026-12-11
"""

from __future__ import annotations

from alembic import op
import sqlalchemy as sa

revision = "0001_initial_saas"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "organizations",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("name", sa.String(200), nullable=False),
        sa.Column("slug", sa.String(120), nullable=False, unique=True),
        sa.Column("plan", sa.String(32), nullable=False, server_default="free"),
        sa.Column("monthly_llm_budget_usd", sa.Float(), nullable=False, server_default="5.0"),
        sa.Column("created_at", sa.String(64), nullable=False),
        sa.Column("updated_at", sa.String(64), nullable=False),
    )
    op.create_index("ix_organizations_slug", "organizations", ["slug"], unique=True)

    op.create_table(
        "users",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("email", sa.String(320), nullable=False, unique=True),
        sa.Column("name", sa.String(200), nullable=False, server_default=""),
        sa.Column("github_login", sa.String(120), nullable=True),
        sa.Column("avatar_url", sa.String(512), nullable=True),
        sa.Column("created_at", sa.String(64), nullable=False),
    )

    op.create_table(
        "memberships",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("org_id", sa.String(64), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("user_id", sa.String(64), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
        sa.Column("role", sa.String(32), nullable=False, server_default="developer"),
        sa.Column("created_at", sa.String(64), nullable=False),
    )

    op.create_table(
        "api_keys",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("org_id", sa.String(64), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("name", sa.String(120), nullable=False),
        sa.Column("key_prefix", sa.String(24), nullable=False),
        sa.Column("key_hash", sa.String(64), nullable=False, unique=True),
        sa.Column("role", sa.String(32), nullable=False, server_default="developer"),
        sa.Column("scopes_json", sa.Text(), nullable=False, server_default='["*"]'),
        sa.Column("last_used_at", sa.String(64), nullable=True),
        sa.Column("revoked_at", sa.String(64), nullable=True),
        sa.Column("created_at", sa.String(64), nullable=False),
    )
    op.create_index("ix_api_keys_key_hash", "api_keys", ["key_hash"], unique=True)

    op.create_table(
        "vcs_installations",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("org_id", sa.String(64), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("provider", sa.String(32), nullable=False, server_default="github"),
        sa.Column("installation_id", sa.Integer(), nullable=False, unique=True),
        sa.Column("account_login", sa.String(120), nullable=False),
        sa.Column("account_type", sa.String(32), nullable=False, server_default="Organization"),
        sa.Column("created_at", sa.String(64), nullable=False),
        sa.Column("updated_at", sa.String(64), nullable=False),
    )

    op.create_table(
        "repositories",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("org_id", sa.String(64), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("vcs_installation_id", sa.String(64), sa.ForeignKey("vcs_installations.id", ondelete="SET NULL"), nullable=True),
        sa.Column("full_name", sa.String(256), nullable=False),
        sa.Column("repo_url", sa.String(512), nullable=False),
        sa.Column("default_branch", sa.String(120), nullable=False, server_default="main"),
        sa.Column("is_private", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("compliance_profile", sa.String(32), nullable=False, server_default="NIST_PQC"),
        sa.Column("data_shelf_life_years", sa.Integer(), nullable=False, server_default="10"),
        sa.Column("created_at", sa.String(64), nullable=False),
        sa.Column("updated_at", sa.String(64), nullable=False),
    )
    op.create_index("idx_repos_org_full_name", "repositories", ["org_id", "full_name"], unique=True)

    op.create_table(
        "scans",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("org_id", sa.String(64), nullable=True),
        sa.Column("repo_id", sa.String(64), nullable=True),
        sa.Column("repo_url", sa.Text(), nullable=False),
        sa.Column("repo_local_path", sa.Text(), nullable=True),
        sa.Column("commit_sha", sa.String(64), nullable=True),
        sa.Column("base_sha", sa.String(64), nullable=True),
        sa.Column("pr_number", sa.Integer(), nullable=True),
        sa.Column("trigger_type", sa.String(32), nullable=False, server_default="manual"),
        sa.Column("status", sa.String(32), nullable=False, server_default="queued"),
        sa.Column("compliance_profile", sa.String(32), nullable=False, server_default="NIST_PQC"),
        sa.Column("data_shelf_life_years", sa.Integer(), nullable=False, server_default="10"),
        sa.Column("before_score", sa.Float(), nullable=True),
        sa.Column("after_score", sa.Float(), nullable=True),
        sa.Column("metrics_json", sa.Text(), nullable=False, server_default="{}"),
        sa.Column("cbom_json", sa.Text(), nullable=True),
        sa.Column("pr_url", sa.Text(), nullable=True),
        sa.Column("error_message", sa.Text(), nullable=True),
        sa.Column("created_at", sa.String(64), nullable=False),
        sa.Column("updated_at", sa.String(64), nullable=False),
    )
    op.create_index("ix_scans_org_id", "scans", ["org_id"])

    op.create_table(
        "findings",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("scan_id", sa.String(64), sa.ForeignKey("scans.id", ondelete="CASCADE"), nullable=False),
        sa.Column("fingerprint", sa.String(64), nullable=True),
        sa.Column("file_path", sa.Text(), nullable=False),
        sa.Column("line_start", sa.Integer(), nullable=False),
        sa.Column("line_end", sa.Integer(), nullable=False),
        sa.Column("language", sa.String(32), nullable=False),
        sa.Column("algorithm", sa.String(64), nullable=False),
        sa.Column("standard_ref", sa.Text(), nullable=False, server_default=""),
        sa.Column("is_false_positive", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("severity", sa.String(32), nullable=False, server_default="high"),
        sa.Column("migration_wave", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("vulnerability_score", sa.Float(), nullable=False, server_default="0"),
        sa.Column("base_urgency_score", sa.Float(), nullable=True),
        sa.Column("urgency_score", sa.Float(), nullable=False, server_default="0"),
        sa.Column("exposure_score", sa.Float(), nullable=False, server_default="0"),
        sa.Column("risk_score", sa.Float(), nullable=False, server_default="0"),
        sa.Column("data_context", sa.Text(), nullable=False, default=""),
        sa.Column("ai_reasoning", sa.Text(), nullable=False, server_default=""),
        sa.Column("code_snippet", sa.Text(), nullable=False, server_default=""),
        sa.Column("fix_tier", sa.String(32), nullable=False, server_default="tier_2_review"),
        sa.Column("recommended_target", sa.Text(), nullable=False, server_default=""),
        sa.Column("patch_diff", sa.Text(), nullable=False, server_default=""),
        sa.Column("verification_json", sa.Text(), nullable=False, server_default="{}"),
    )
    op.create_index("ix_findings_scan_id", "findings", ["scan_id"])

    op.create_table(
        "trace_events",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("scan_id", sa.String(64), sa.ForeignKey("scans.id", ondelete="CASCADE"), nullable=False),
        sa.Column("event_type", sa.String(32), nullable=False),
        sa.Column("stage", sa.String(64), nullable=False),
        sa.Column("tool_name", sa.String(128), nullable=True),
        sa.Column("message", sa.Text(), nullable=False),
        sa.Column("payload_json", sa.Text(), nullable=False, server_default="{}"),
        sa.Column("created_at", sa.String(64), nullable=False),
    )
    op.create_index("idx_trace_scan_id_id", "trace_events", ["scan_id", "id"])

    op.create_table(
        "suppressions",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("org_id", sa.String(64), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("repo_id", sa.String(64), nullable=True),
        sa.Column("fingerprint", sa.String(64), nullable=True),
        sa.Column("file_path", sa.Text(), nullable=False),
        sa.Column("algorithm", sa.String(64), nullable=False),
        sa.Column("kind", sa.String(32), nullable=False, server_default="false_positive"),
        sa.Column("reason", sa.Text(), nullable=False, server_default=""),
        sa.Column("created_by", sa.String(128), nullable=True),
        sa.Column("expires_at", sa.String(64), nullable=True),
        sa.Column("created_at", sa.String(64), nullable=False),
    )

    op.create_table(
        "tls_endpoints",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("org_id", sa.String(64), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("domain", sa.String(255), nullable=False),
        sa.Column("port", sa.Integer(), nullable=False, server_default="443"),
        sa.Column("last_status", sa.String(64), nullable=True),
        sa.Column("last_pqc_hybrid", sa.Boolean(), nullable=True),
        sa.Column("last_checked_at", sa.String(64), nullable=True),
        sa.Column("created_at", sa.String(64), nullable=False),
    )

    op.create_table(
        "tls_probes",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("org_id", sa.String(64), nullable=True),
        sa.Column("endpoint_id", sa.String(64), nullable=True),
        sa.Column("domain", sa.String(255), nullable=False),
        sa.Column("port", sa.Integer(), nullable=False),
        sa.Column("tls_version", sa.String(32), nullable=True),
        sa.Column("cipher", sa.String(128), nullable=True),
        sa.Column("cert_algo", sa.String(64), nullable=True),
        sa.Column("pqc_hybrid_supported", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("negotiated_group", sa.String(64), nullable=True),
        sa.Column("raw_json", sa.Text(), nullable=False, server_default="{}"),
        sa.Column("created_at", sa.String(64), nullable=False),
    )


def downgrade() -> None:
    op.drop_table("tls_probes")
    op.drop_table("tls_endpoints")
    op.drop_table("suppressions")
    op.drop_index("idx_trace_scan_id_id", table_name="trace_events")
    op.drop_table("trace_events")
    op.drop_index("ix_findings_scan_id", table_name="findings")
    op.drop_table("findings")
    op.drop_index("ix_scans_org_id", table_name="scans")
    op.drop_table("scans")
    op.drop_index("idx_repos_org_full_name", table_name="repositories")
    op.drop_table("repositories")
    op.drop_table("vcs_installations")
    op.drop_index("ix_api_keys_key_hash", table_name="api_keys")
    op.drop_table("api_keys")
    op.drop_table("memberships")
    op.drop_table("users")
    op.drop_index("ix_organizations_slug", table_name="organizations")
    op.drop_table("organizations")
