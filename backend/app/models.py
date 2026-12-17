# 📡 Trading signals: https://194-242-56-10.sslip.io/m/gh
"""SQLAlchemy 2.0 ORM models for multi-tenant QuantumPatch SaaS (PostgreSQL & SQLite)."""

from __future__ import annotations

import hashlib
from datetime import datetime
from typing import Optional

from sqlalchemy import (
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    false,
    true,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    """Declarative base shared across FastAPI, worker, and Alembic migrations."""


def compute_finding_fingerprint(file_path: str, algorithm: str, line_start: int = 1) -> str:
    """Legacy line-based fingerprint (path + algorithm + line number).

    Findings now carry the engine's content-based fingerprint (quantumpatch_engine.compute_fingerprint),
    which survives code moving. This one is still computed to match suppressions created before that.
    """
    norm_path = file_path.replace("\\", "/").lstrip("./").lower()
    raw = f"{norm_path}:{algorithm.strip().upper()}:{int(line_start or 1)}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:20]


class Organization(Base):
    __tablename__ = "organizations"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    slug: Mapped[str] = mapped_column(String(120), unique=True, nullable=False, index=True)
    plan: Mapped[str] = mapped_column(String(32), nullable=False, default="free")
    monthly_llm_budget_usd: Mapped[float] = mapped_column(Float, nullable=False, default=5.0)
    created_at: Mapped[str] = mapped_column(String(64), nullable=False)
    updated_at: Mapped[str] = mapped_column(String(64), nullable=False)


class User(Base):
    """A person who signs in to the web app (machines use API keys instead)."""

    __tablename__ = "users"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    # Stored lower-cased (see app.security.normalize_email), so lookups are case-insensitive
    email: Mapped[str] = mapped_column(String(320), unique=True, nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(200), nullable=False, default="")
    github_login: Mapped[Optional[str]] = mapped_column(String(120), nullable=True)
    avatar_url: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)
    created_at: Mapped[str] = mapped_column(String(64), nullable=False)
    # Argon2id hash; NULL for accounts that only sign in through GitHub/OIDC
    password_hash: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    email_verified_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, server_default=true())
    # Administers the whole self-hosted instance (created by first-run setup)
    is_instance_admin: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default=false())
    last_login_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)


class Membership(Base):
    __tablename__ = "memberships"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    org_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    user_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    role: Mapped[str] = mapped_column(String(32), nullable=False, default="developer")
    created_at: Mapped[str] = mapped_column(String(64), nullable=False)


Index("uq_memberships_org_user", Membership.org_id, Membership.user_id, unique=True)


class APIKey(Base):
    __tablename__ = "api_keys"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    org_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    key_prefix: Mapped[str] = mapped_column(String(24), nullable=False)
    key_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    role: Mapped[str] = mapped_column(String(32), nullable=False, default="developer")
    scopes_json: Mapped[str] = mapped_column(Text, nullable=False, default='["*"]')
    last_used_at: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    revoked_at: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    created_at: Mapped[str] = mapped_column(String(64), nullable=False)
    created_by_user_id: Mapped[Optional[str]] = mapped_column(
        String(64), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    expires_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)


class VCSInstallation(Base):
    __tablename__ = "vcs_installations"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    org_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    provider: Mapped[str] = mapped_column(String(32), nullable=False, default="github")
    installation_id: Mapped[int] = mapped_column(Integer, unique=True, nullable=False)
    account_login: Mapped[str] = mapped_column(String(120), nullable=False)
    account_type: Mapped[str] = mapped_column(String(32), nullable=False, default="Organization")
    created_at: Mapped[str] = mapped_column(String(64), nullable=False)
    updated_at: Mapped[str] = mapped_column(String(64), nullable=False)


class Repository(Base):
    __tablename__ = "repositories"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    org_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    vcs_installation_id: Mapped[Optional[str]] = mapped_column(
        String(64), ForeignKey("vcs_installations.id", ondelete="SET NULL"), nullable=True
    )
    full_name: Mapped[str] = mapped_column(String(256), nullable=False)
    repo_url: Mapped[str] = mapped_column(String(512), nullable=False)
    default_branch: Mapped[str] = mapped_column(String(120), nullable=False, default="main")
    is_private: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    compliance_profile: Mapped[str] = mapped_column(String(32), nullable=False, default="NIST_PQC")
    data_shelf_life_years: Mapped[int] = mapped_column(Integer, nullable=False, default=10)
    created_at: Mapped[str] = mapped_column(String(64), nullable=False)
    updated_at: Mapped[str] = mapped_column(String(64), nullable=False)


Index("idx_repos_org_full_name", Repository.org_id, Repository.full_name, unique=True)


class ScanRow(Base):
    __tablename__ = "scans"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    org_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True, index=True)
    repo_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True, index=True)
    repo_url: Mapped[str] = mapped_column(Text, nullable=False)
    repo_local_path: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    commit_sha: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    base_sha: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    pr_number: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    trigger_type: Mapped[str] = mapped_column(String(32), nullable=False, default="manual")
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="queued")
    compliance_profile: Mapped[str] = mapped_column(String(32), nullable=False, default="NIST_PQC")
    data_shelf_life_years: Mapped[int] = mapped_column(Integer, nullable=False, default=10)
    before_score: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    after_score: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    metrics_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    cbom_json: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    pr_url: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    error_message: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    created_at: Mapped[str] = mapped_column(String(64), nullable=False)
    updated_at: Mapped[str] = mapped_column(String(64), nullable=False)


class FindingRow(Base):
    __tablename__ = "findings"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    scan_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True
    )
    fingerprint: Mapped[Optional[str]] = mapped_column(String(64), nullable=True, index=True)
    file_path: Mapped[str] = mapped_column(Text, nullable=False)
    line_start: Mapped[int] = mapped_column(Integer, nullable=False)
    line_end: Mapped[int] = mapped_column(Integer, nullable=False)
    language: Mapped[str] = mapped_column(String(32), nullable=False)
    algorithm: Mapped[str] = mapped_column(String(64), nullable=False)
    standard_ref: Mapped[str] = mapped_column(Text, nullable=False, default="")
    is_false_positive: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    severity: Mapped[str] = mapped_column(String(32), nullable=False, default="high")
    migration_wave: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    vulnerability_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    base_urgency_score: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    urgency_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    exposure_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    risk_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    data_context: Mapped[str] = mapped_column(Text, nullable=False, default="")
    ai_reasoning: Mapped[str] = mapped_column(Text, nullable=False, default="")
    code_snippet: Mapped[str] = mapped_column(Text, nullable=False, default="")
    fix_tier: Mapped[str] = mapped_column(String(32), nullable=False, default="tier_2_review")
    recommended_target: Mapped[str] = mapped_column(Text, nullable=False, default="")
    patch_diff: Mapped[str] = mapped_column(Text, nullable=False, default="")
    verification_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    # Engine stateful-data classifier: "stored" / "external" make a finding Tier-2c (never auto-patched).
    data_impact: Mapped[str] = mapped_column(String(16), nullable=False, default="", server_default="")
    data_impact_reason: Mapped[str] = mapped_column(Text, nullable=False, default="", server_default="")
    data_impact_plan: Mapped[str] = mapped_column(Text, nullable=False, default="", server_default="")
    # Engine tier2.py: "config" (2a) / "in_repo" (2b) / "cross_boundary" (2c) / "", why, and 2a preconditions
    tier2_class: Mapped[str] = mapped_column(String(16), nullable=False, default="", server_default="")
    tier2_reason: Mapped[str] = mapped_column(Text, nullable=False, default="", server_default="")
    tier2_preconditions_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]", server_default="[]")


class TraceEventRow(Base):
    __tablename__ = "trace_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    scan_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True
    )
    event_type: Mapped[str] = mapped_column(String(32), nullable=False)
    stage: Mapped[str] = mapped_column(String(64), nullable=False)
    tool_name: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    message: Mapped[str] = mapped_column(Text, nullable=False)
    payload_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    created_at: Mapped[str] = mapped_column(String(64), nullable=False)


Index("idx_trace_scan_id_id", TraceEventRow.scan_id, TraceEventRow.id)


class SuppressionRow(Base):
    __tablename__ = "suppressions"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    org_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    repo_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True, index=True)
    fingerprint: Mapped[Optional[str]] = mapped_column(String(64), nullable=True, index=True)
    file_path: Mapped[str] = mapped_column(Text, nullable=False)
    algorithm: Mapped[str] = mapped_column(String(64), nullable=False)
    kind: Mapped[str] = mapped_column(String(32), nullable=False, default="false_positive")
    reason: Mapped[str] = mapped_column(Text, nullable=False, default="")
    created_by: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    expires_at: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    created_at: Mapped[str] = mapped_column(String(64), nullable=False)


class TLSEndpointRow(Base):
    __tablename__ = "tls_endpoints"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    org_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    domain: Mapped[str] = mapped_column(String(255), nullable=False)
    port: Mapped[int] = mapped_column(Integer, nullable=False, default=443)
    last_status: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    last_pqc_hybrid: Mapped[Optional[bool]] = mapped_column(Boolean, nullable=True)
    last_checked_at: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    created_at: Mapped[str] = mapped_column(String(64), nullable=False)


class TLSProbeRow(Base):
    __tablename__ = "tls_probes"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    org_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True, index=True)
    endpoint_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True, index=True)
    domain: Mapped[str] = mapped_column(String(255), nullable=False)
    port: Mapped[int] = mapped_column(Integer, nullable=False)
    tls_version: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    cipher: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    cert_algo: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    pqc_hybrid_supported: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    negotiated_group: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    raw_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    created_at: Mapped[str] = mapped_column(String(64), nullable=False)


class JobRow(Base):
    """Background job queue (scan / fix pipelines), consumed by workers.

    Workers claim jobs with `SELECT ... FOR UPDATE SKIP LOCKED`, so several workers can
    share one queue without ever taking the same job. A claimed job holds a lease
    (`locked_until`) that the worker keeps extending while it runs; if the worker dies,
    the lease expires and the job is retried (up to `max_attempts`) or marked failed.
    Timestamps are real `timestamptz` columns because the queue compares them in SQL.
    """

    __tablename__ = "jobs"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    job_type: Mapped[str] = mapped_column(String(32), nullable=False)
    payload_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="queued")
    attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    max_attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=3)
    run_after: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    locked_by: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    locked_until: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    last_error: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    finished_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)


Index("idx_jobs_status_run_after", JobRow.status, JobRow.run_after)


# --------------------------------------------------------------------------- authentication
# Secrets (session tokens, reset/verification links, invite links) are never stored:
# only their SHA-256 hash, so a database leak does not hand out working credentials.
# These tables use real timestamptz columns because expiry is compared in queries.


class UserIdentity(Base):
    """An external sign-in (GitHub now, OIDC later) linked to a user."""

    __tablename__ = "user_identities"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    user_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    provider: Mapped[str] = mapped_column(String(32), nullable=False)
    provider_user_id: Mapped[str] = mapped_column(String(255), nullable=False)
    email: Mapped[Optional[str]] = mapped_column(String(320), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_used_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)


Index("uq_user_identities_provider_subject", UserIdentity.provider, UserIdentity.provider_user_id, unique=True)


class SessionRow(Base):
    """A signed-in browser session (the cookie holds the token; only its hash is stored)."""

    __tablename__ = "sessions"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    user_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    active_org_id: Mapped[Optional[str]] = mapped_column(
        String(64), ForeignKey("organizations.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    # Sliding expiry, extended on use, but never past absolute_expires_at
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    absolute_expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    revoked_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    ip_address: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    user_agent: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)


class AuthToken(Base):
    """Single-use token for email verification or password reset."""

    __tablename__ = "auth_tokens"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    purpose: Mapped[str] = mapped_column(String(32), nullable=False)  # verify_email | password_reset
    user_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    used_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)


class Invite(Base):
    """An invitation to join an organization with a given role."""

    __tablename__ = "invites"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    org_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    email: Mapped[str] = mapped_column(String(320), nullable=False)
    role: Mapped[str] = mapped_column(String(32), nullable=False)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    invited_by_user_id: Mapped[Optional[str]] = mapped_column(
        String(64), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    accepted_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)


class AuthEvent(Base):
    """Security log: sign-ins (successful and failed), password changes, key creation, ..."""

    __tablename__ = "auth_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    event: Mapped[str] = mapped_column(String(48), nullable=False)
    success: Mapped[bool] = mapped_column(Boolean, nullable=False)
    user_id: Mapped[Optional[str]] = mapped_column(
        String(64), ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    email: Mapped[Optional[str]] = mapped_column(String(320), nullable=True)
    ip_address: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    user_agent: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)
    detail: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)


class LLMProvider(Base):
    """An organization's own AI provider (bring your own key): an OpenAI-compatible endpoint.

    The API key is stored encrypted (app/security/secretbox.py, bound to org and provider id) and never
    returned by the API: only its last 4 characters.
    """

    __tablename__ = "llm_providers"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    org_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    role: Mapped[str] = mapped_column(String(16), nullable=False)          # "primary" | "fallback"
    preset: Mapped[str] = mapped_column(String(32), nullable=False, default="custom")
    label: Mapped[str] = mapped_column(String(120), nullable=False)
    base_url: Mapped[str] = mapped_column(Text, nullable=False)
    encrypted_key: Mapped[str] = mapped_column(Text, nullable=False)       # "" for keyless local servers
    key_last4: Mapped[str] = mapped_column(String(8), nullable=False, default="")
    fast_model: Mapped[str] = mapped_column(String(200), nullable=False)
    strong_model: Mapped[str] = mapped_column(String(200), nullable=False)
    # USD per 1M tokens, used to estimate spend against the monthly budget
    fast_input_cost_per_1m: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    fast_output_cost_per_1m: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    strong_input_cost_per_1m: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    strong_output_cost_per_1m: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    # The provider's limits to stay inside (free tiers); 0 = no limit. See quantumpatch_engine.llm.pacing.
    requests_per_minute: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    tokens_per_minute: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    max_concurrency: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    last_tested_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    last_test_ok: Mapped[Optional[bool]] = mapped_column(Boolean, nullable=True)
    last_test_message: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    created_by_user_id: Mapped[Optional[str]] = mapped_column(
        String(64), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

    __table_args__ = (Index("uq_llm_providers_org_role", "org_id", "role", unique=True),)


class LLMUsage(Base):
    """What AI calls cost, per organization: the monthly budget is the sum of this month's rows."""

    __tablename__ = "llm_usage"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    org_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    scan_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    source: Mapped[str] = mapped_column(String(16), nullable=False)         # "org" | "platform"
    purpose: Mapped[str] = mapped_column(String(32), nullable=False)        # "triage" | "fix" | "ask" | ...
    cost_usd: Mapped[float] = mapped_column(Float, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

    __table_args__ = (Index("ix_llm_usage_org_created", "org_id", "created_at"),)


class TriageVerdict(Base):
    """An AI analyst verdict, remembered by the code's fingerprint so a rescan of unchanged code needn't ask again.

    Per organization and repository (never shared across tenants), and per compliance profile and data shelf
    life, since both shape the verdict's scores. `verdict_json` is the analyst's raw answer: reusing it goes
    through the same guards as a fresh one. Entries older than QP_AI_VERDICT_CACHE_DAYS aren't used.
    """

    __tablename__ = "triage_verdicts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    org_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    repo_url: Mapped[str] = mapped_column(Text, nullable=False)
    fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    compliance_profile: Mapped[str] = mapped_column(String(32), nullable=False)
    data_shelf_life_years: Mapped[int] = mapped_column(Integer, nullable=False)
    version: Mapped[str] = mapped_column(String(32), nullable=False)  # prompt/logic version; others are ignored
    verdict_json: Mapped[str] = mapped_column(Text, nullable=False)
    scan_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)  # where it was decided
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

    __table_args__ = (Index("ix_triage_verdicts_lookup", "org_id", "fingerprint"),)
