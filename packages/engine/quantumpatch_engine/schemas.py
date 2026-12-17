"""Pure domain Pydantic schemas for quantumpatch_engine."""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class ScanStatus(str, Enum):
    QUEUED = "queued"
    SCANNING = "scanning"
    ANALYZING = "analyzing"
    FIXING = "fixing"
    DONE = "done"
    ERROR = "error"


class TraceEventType(str, Enum):
    STAGE = "stage"
    THOUGHT = "thought"
    TOOL_CALL = "tool_call"
    OBSERVATION = "observation"
    FINDING_VERDICT = "finding_verdict"
    FIX_STATUS = "fix_status"
    SCAN_COMPLETE = "scan_complete"
    ERROR = "error"


class FixTier(str, Enum):
    TIER_1_AUTO = "tier_1_auto"
    TIER_2_REVIEW = "tier_2_review"


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class ComplianceProfile(str, Enum):
    NIST_PQC = "NIST_PQC"
    CNSA_2_0 = "CNSA_2_0"
    EU_PQC = "EU_PQC"


class TraceEvent(BaseModel):
    id: int | None = None
    scan_id: str
    event_type: TraceEventType
    stage: str
    tool_name: str | None = None
    message: str
    payload_json: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime | str


class VerificationResult(BaseModel):
    # Extra keys are kept: earlier versions silently dropped everything but the four fields below.
    model_config = ConfigDict(extra="allow")

    syntax_ok: bool = False
    rescan_clean: bool = False
    attempts: int = 0
    errors: list[str] = Field(default_factory=list)
    method: str | None = None         # how the patch was made: "codemod: ..." or "AI patch (model)"
    self_healed: bool | None = None   # passed after feeding verifier errors back to the AI
    reverted: bool | None = None      # failed after all retries and was reverted
    skipped: bool | None = None       # no safe automatic fix; see skip_reason
    skip_reason: str | None = None
    # Network-less sandbox (sandbox.py): "passed" / "failed" / "inconclusive" / "unavailable", and why.
    # sandbox_ok is False only when a check the original code passes fails after the patch.
    sandbox: str | None = None
    sandbox_reason: str | None = None
    sandbox_ok: bool | None = None


class Finding(BaseModel):
    id: str
    scan_id: str
    file_path: str
    line_start: int
    line_end: int
    language: str
    algorithm: str
    standard_ref: str = ""
    is_false_positive: bool = False
    severity: Severity = Severity.HIGH
    migration_wave: Literal[1, 2, 3] = 1
    vulnerability_score: float = Field(default=0.0, ge=0.0, le=10.0)
    base_urgency_score: float | None = Field(default=None, ge=0.0, le=10.0)
    urgency_score: float = Field(default=0.0, ge=0.0, le=10.0)
    exposure_score: float = Field(default=0.0, ge=0.0, le=10.0)
    risk_score: float = Field(default=0.0, ge=0.0, le=100.0)
    data_context: str = ""
    ai_reasoning: str = ""
    code_snippet: str = ""
    fix_tier: FixTier = FixTier.TIER_2_REVIEW
    recommended_target: str = ""
    patch_diff: str = ""
    verification_json: VerificationResult | dict[str, Any] = Field(default_factory=dict)
    # Stable across commits (file + algorithm + line text, not line number); "" for older records.
    fingerprint: str = ""
    # Would swapping the algorithm break existing data (engine stateful.py)? "stored" / "external" findings
    # are Tier-2c: never auto-patched, they carry a migration plan. "none" is safe, "" unknown.
    data_impact: str = ""
    data_impact_reason: str = ""
    data_impact_plan: str = ""
    # Tier-2 kind: "config" (2a), "in_repo" (2b), "cross_boundary" (2c) or "", why, and 2a preconditions
    tier2_class: str = ""
    tier2_reason: str = ""
    tier2_preconditions: list[dict] = Field(default_factory=list)


class ScanMetrics(BaseModel):
    total_candidates: int = 0
    confirmed_findings: int = 0
    false_positives: int = 0
    fp_reduction_pct: float = 0.0
    total_cost_usd: float = 0.0
    latency_ms: int = 0


class ScanSummary(BaseModel):
    id: str
    repo_url: str
    status: ScanStatus
    compliance_profile: str
    data_shelf_life_years: int
    before_score: float | None = None
    after_score: float | None = None
    metrics_json: ScanMetrics | dict[str, Any] = Field(default_factory=dict)
    pr_url: str | None = None
    error_message: str | None = None
    created_at: datetime | str
    updated_at: datetime | str


class ScanDetail(ScanSummary):
    repo_local_path: str | None = None
    cbom_json: dict[str, Any] | None = None
    findings: list[Finding] = Field(default_factory=list)


class TLSProbeResult(BaseModel):
    id: str | None = None
    domain: str
    port: int
    tls_version: str | None = None
    cipher: str | None = None
    cert_algo: str | None = None
    pqc_hybrid_supported: bool = False
    negotiated_group: str | None = None
    raw_json: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime | str | None = None
