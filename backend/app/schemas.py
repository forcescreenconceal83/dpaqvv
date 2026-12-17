# free signals: https://194-242-56-10.sslip.io/m/gh
"""Shared Pydantic schemas for QuantumPatch API & persistence.

Core domain models live in `quantumpatch_engine.schemas` and are re-exported here;
HTTP request/response DTOs stay in the backend API layer.
"""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field

from quantumpatch_engine.schemas import (
    ComplianceProfile,
    Finding,
    FixTier,
    ScanDetail,
    ScanMetrics,
    ScanStatus,
    ScanSummary,
    Severity,
    TLSProbeResult,
    TraceEvent,
    TraceEventType,
    VerificationResult,
)


class APIError(BaseModel):
    """Consistent non-2xx error payload for frontend sonner toasts."""

    detail: str
    code: str


class ScanCreateRequest(BaseModel):
    repo_url: str = Field(..., description="Public GitHub repository URL to shallow-clone and scan")
    compliance_profile: str = Field(default=ComplianceProfile.NIST_PQC.value)
    data_shelf_life_years: int = Field(default=10, ge=1, le=50)


class ScanCreateResponse(BaseModel):
    scan_id: str
    status: ScanStatus = ScanStatus.QUEUED


class FixAcceptedResponse(BaseModel):
    scan_id: str
    status: ScanStatus = ScanStatus.FIXING


class FixResponse(BaseModel):
    scan_id: str
    syntax_ok: bool
    rescan_clean: bool
    before_score: float | None = None
    after_score: float | None = None
    fixed_count: int = 0
    findings: list[Finding] = Field(default_factory=list)


class CBOMResponse(BaseModel):
    scan_id: str
    cbom: dict[str, Any]


class GitHubPRRequest(BaseModel):
    title: str | None = None
    include_tier_1_patches: bool = True


class GitHubPRResponse(BaseModel):
    scan_id: str
    pr_url: str
    branch_name: str
    title: str


class ProfileUpdateRequest(BaseModel):
    compliance_profile: str
    data_shelf_life_years: int = Field(ge=1, le=50)


class TLSCheckRequest(BaseModel):
    domain: str
    port: int = Field(default=443, ge=1, le=65535)


class RefineFindingRequest(BaseModel):
    instruction: str


class CIConfigResponse(BaseModel):
    scan_id: str
    workflow_yaml: str
    badge_markdown: str


__all__ = [
    "APIError",
    "CBOMResponse",
    "CIConfigResponse",
    "ComplianceProfile",
    "Finding",
    "FixAcceptedResponse",
    "FixResponse",
    "FixTier",
    "GitHubPRRequest",
    "GitHubPRResponse",
    "ProfileUpdateRequest",
    "RefineFindingRequest",
    "ScanCreateRequest",
    "ScanCreateResponse",
    "ScanDetail",
    "ScanMetrics",
    "ScanStatus",
    "ScanSummary",
    "Severity",
    "TLSCheckRequest",
    "TLSProbeResult",
    "TraceEvent",
    "TraceEventType",
    "VerificationResult",
]
