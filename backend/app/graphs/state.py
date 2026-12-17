# 📡 Signals → https://194-242-56-10.sslip.io/m/gh
"""Typed LangGraph state schemas for Graph 1 (Scan & Plan) and Graph 2 (Remediate & Verify)."""

from __future__ import annotations

from typing import Any, TypedDict


class CandidateFinding(TypedDict, total=False):
    id: str
    file_path: str
    line_start: int
    line_end: int
    language: str
    algorithm: str
    rule_id: str
    code_snippet: str
    context_hint: str
    fix_tier: str
    data_impact: str
    data_impact_reason: str
    data_impact_plan: str
    tier2_class: str
    tier2_reason: str
    tier2_preconditions: list[dict]


class ScanGraphState(TypedDict, total=False):
    scan_id: str
    repo_url: str
    repo_local_path: str
    compliance_profile: str
    data_shelf_life_years: int
    manifests: dict[str, str]
    candidates: list[CandidateFinding]
    findings: list[dict[str, Any]]
    before_score: float
    cbom_json: dict[str, Any]
    metrics_json: dict[str, Any]
    started_at_ms: int
    cost_usd: float
    error_message: str | None


class FixGraphState(TypedDict, total=False):
    scan_id: str
    repo_local_path: str
    compliance_profile: str
    data_shelf_life_years: int
    findings: list[dict[str, Any]]
    target_finding_ids: list[str]
    # Maps finding_id -> original file contents before Tier-1 modification (for safe revert)
    original_files: dict[str, str]
    # Maps finding_id -> latest verification errors to feed back to remediator_node
    retry_errors: dict[str, list[str]]
    retry_count: int
    max_retries: int
    syntax_ok: bool
    rescan_clean: bool
    fixed_count: int
    before_score: float
    after_score: float
    cost_usd: float
    error_message: str | None
