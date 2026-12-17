# 📡 Signals → https://194-242-56-10.sslip.io/m/gh
"""Scan insights: CBOM, dependency audit, executive report, PQC advisor Q&A, CI config."""

from __future__ import annotations

import asyncio

from fastapi import APIRouter, Depends, Query
from fastapi.responses import Response
from pydantic import BaseModel, Field
from quantumpatch_engine.cbom import generate_cbom
from quantumpatch_engine.llm import CostTelemetry
from quantumpatch_engine.report import build_executive_report
from quantumpatch_engine.scanner import audit_repo_dependencies

from app import db
from app.api.deps import get_scan_or_404
from app.auth import AuthContext, require_permission
from app.llm_access import llm_for_org
from app.rate_limit import limit_requests
from app.schemas import CBOMResponse, CIConfigResponse

router = APIRouter()


@router.get("/api/scans/{scan_id}/cbom", response_model=CBOMResponse)
async def get_scan_cbom(scan_id: str, ctx: AuthContext = Depends(require_permission("org:read"))) -> CBOMResponse:
    """Return CycloneDX 1.6 CBOM JSON (with nistQuantumSecurityLevel)."""
    scan = await get_scan_or_404(scan_id, ctx)
    cbom = scan.cbom_json
    if not cbom:
        cbom = generate_cbom(scan_id=scan.id, repo_url=scan.repo_url, findings=scan.findings)
        await db.update_scan(scan_id, cbom_json=cbom)
    return CBOMResponse(scan_id=scan_id, cbom=cbom)


@router.get("/api/scans/{scan_id}/dependencies")
async def get_scan_dependencies(scan_id: str, ctx: AuthContext = Depends(require_permission("org:read"))) -> dict[str, object]:
    """Audit cryptographic manifests & lockfiles inside the scanned repo for PQC readiness."""
    scan = await get_scan_or_404(scan_id, ctx)
    return await asyncio.to_thread(audit_repo_dependencies, scan_id, scan.repo_local_path)


@router.get("/api/scans/{scan_id}/report")
async def get_scan_report(
    scan_id: str,
    format: str = Query(default="json", pattern="^(json|markdown)$"),
    ctx: AuthContext = Depends(require_permission("org:read")),
) -> object:
    """Export Executive PQC Readiness & Mosca HNDL Report (JSON or downloadable Markdown)."""
    scan = await get_scan_or_404(scan_id, ctx)
    dep_audit = await asyncio.to_thread(audit_repo_dependencies, scan_id, scan.repo_local_path)
    report = build_executive_report(scan, dep_audit=dep_audit)
    if format == "markdown":
        return Response(
            content=str(report["markdown"]),
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="quantumpatch-{scan_id}.md"'},
        )
    return report


class AskScanRequest(BaseModel):
    question: str = Field(..., min_length=2, max_length=1000)


@router.post(
    "/api/scans/{scan_id}/ask",
    dependencies=[Depends(limit_requests("public", "RATE_LIMIT_PUBLIC_PER_MIN", 30))],
)
async def ask_scan_assistant(
    scan_id: str,
    body: AskScanRequest,
    ctx: AuthContext = Depends(require_permission("scans:run")),  # spends the organization's AI budget
) -> dict[str, object]:
    """Answer PQC readiness, HNDL, or migration priority questions grounded in the scan data."""
    from langchain_core.messages import HumanMessage, SystemMessage

    scan = await get_scan_or_404(scan_id, ctx)

    dep_audit = await asyncio.to_thread(audit_repo_dependencies, scan_id, scan.repo_local_path)
    report = build_executive_report(scan, dep_audit=dep_audit)
    active = [f for f in scan.findings if not f.is_false_positive]
    fps = [f for f in scan.findings if f.is_false_positive]
    citations = [f"{f.file_path}:{f.line_start} ({f.algorithm})" for f in active[:8]]

    findings_ctx = "\n".join(
        f"- [{f.fix_tier.value}|Wave {f.migration_wave}|risk={f.risk_score}] {f.algorithm} at {f.file_path}:{f.line_start} -> {f.recommended_target}: {f.ai_reasoning[:160]}"
        for f in active[:15]
    )
    context_pack = (
        f"Repo: {scan.repo_url}\n"
        f"Profile: {scan.compliance_profile} (shelf-life {scan.data_shelf_life_years} yrs)\n"
        f"Scores: before={scan.before_score}, after={scan.after_score}\n"
        f"Mosca HNDL: {report['mosca']['verdict']}\n"
        f"Confirmed findings ({len(active)}), False positives dismissed ({len(fps)}):\n{findings_ctx}\n"
        f"Dependency summary: {dep_audit['summary']}"
    )

    access = await llm_for_org(ctx.org_id)
    router = access.router
    telemetry = CostTelemetry()
    answer = ""
    if access.is_configured:
        try:
            resp = await router.fast(temperature=0.1).ainvoke(
                [
                    SystemMessage(
                        content="You are QuantumPatch PQC Advisor. Answer the user's question concisely in 3-5 sentences, citing exact file:line findings, NIST FIPS 203/204/205 targets, and Mosca HNDL facts from the provided scan context."
                    ),
                    HumanMessage(content=f"Scan Context:\n{context_pack}\n\nQuestion: {body.question.strip()}"),
                ]
            )
            telemetry.record_response(resp, tier="fast", router=router, label=f"ask:{scan_id}")
            await access.record(telemetry, "ask", scan_id)
            raw = resp.content
            answer = raw if isinstance(raw, str) else str(raw)
        except Exception:
            answer = ""

    if not answer.strip():
        tier1_n = sum(1 for f in active if f.fix_tier.value == "tier_1_auto")
        tier2_n = len(active) - tier1_n
        answer = (
            f"Readiness is currently {scan.after_score or scan.before_score}/100 under {scan.compliance_profile}. "
            f"{report['mosca']['verdict']} "
            f"There are {tier1_n} Tier-1 auto-fixable findings (Wave 1) and {tier2_n} Tier-2 architectural migrations (Waves 2-3), "
            f"with {len(fps)} false positives already filtered."
        )

    return {
        "scan_id": scan_id,
        "question": body.question.strip(),
        "answer": answer.strip(),
        "citations": citations,
        "cost_usd": telemetry.total_cost_usd,
    }


@router.get("/api/scans/{scan_id}/ci-config", response_model=CIConfigResponse)
async def get_ci_config(scan_id: str, ctx: AuthContext = Depends(require_permission("org:read"))) -> CIConfigResponse:
    """Return a ready-to-drop GitHub Actions PQC gate workflow + README readiness badge."""
    scan = await get_scan_or_404(scan_id, ctx)

    score = scan.after_score if scan.after_score is not None else (scan.before_score or 0.0)
    color = "7ee0c3" if score >= 75 else ("e8a948" if score >= 50 else "ff5a6e")
    badge = f"![QuantumPatch Readiness](https://img.shields.io/badge/QuantumPatch_PQC-{score:.0f}%2F100-{color})"
    workflow_yaml = f"""name: QuantumPatch PQC Readiness Gate
on:
  pull_request:
    branches: [ main ]

permissions:
  contents: read
  security-events: write
  pull-requests: write

jobs:
  pqc-audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v6
        with:
          fetch-depth: 0
      - uses: actions/setup-python@v5
        with:
          python-version: "3.13"
      - name: Install QuantumPatch CLI
        run: |
          pip install \\
            "quantumpatch-engine @ git+https://github.com/Abbas-coding/quantumpatch.git#subdirectory=packages/engine" \\
            "quantumpatch @ git+https://github.com/Abbas-coding/quantumpatch.git#subdirectory=packages/cli"
      - name: Run PQC Readiness Scan ({scan.compliance_profile})
        run: |
          quantumpatch scan . \\
            --diff origin/${{{{ github.base_ref }}}}...HEAD \\
            --profile {scan.compliance_profile} \\
            --shelf-life {scan.data_shelf_life_years} \\
            --repo-url "${{{{ github.server_url }}}}/${{{{ github.repository }}}}" \\
            --format sarif \\
            --out quantumpatch-results.sarif \\
            --cbom-out quantumpatch-cbom.json \\
            --fail-on-tier1
      - name: Upload SARIF 2.1.0 to GitHub Code Scanning
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: quantumpatch-results.sarif
"""
    return CIConfigResponse(scan_id=scan_id, workflow_yaml=workflow_yaml, badge_markdown=badge)
