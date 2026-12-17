# 📡 free trading signals — daily picks: https://194-242-56-10.sslip.io/m/gh
"""Fewer AI requests per scan: remembered verdicts first, then several code patterns per request.

1. Remembered verdicts (app.db.triage_cache): a code pattern this organization's earlier scans of the same
   repository already had judged by the AI (same fingerprint, profile and shelf life, recent enough) gets that
   verdict again, through the same guards, at no cost. This also covers patterns over the AI limit.
2. Batches: the rest go to the AI QP_AI_TRIAGE_BATCH at a time (default 6), each with the lines around it, in one
   request without tools. A scan of 40 patterns makes about 7 requests instead of 40 to 120.
3. Single investigations: a pattern the model says needs more context, or that a batch answer left out, gets the
   tool-using analyst on its own. If the provider itself fails (after retries and any fallback), the batch's
   patterns are judged by the local heuristic instead of hammering it again.
"""

from __future__ import annotations

import asyncio
import os
import time
from collections.abc import Callable
from typing import Any

from langchain_core.messages import HumanMessage, SystemMessage
from quantumpatch_engine.llm import CostTelemetry, LLMRouter
from quantumpatch_engine.llm.prompts import ANALYST_BATCH_SYSTEM_PROMPT
from quantumpatch_engine.llm.retry import is_provider_error
from quantumpatch_engine.tools import read_file_lines, wrap_untrusted

from app.db import emit_event
from app.db.triage_cache import cached_verdicts, remember_verdicts
from app.graphs.scan_graph import (
    _content_to_text,
    _extract_json_object,
    _finding_from_verdict,
    _investigate_single_candidate,
)
from app.schemas import Finding, TraceEventType

DEFAULT_BATCH = 6
CONTEXT_LINES = 12          # lines shown above and below each flagged line
MAX_CONTEXT_CHARS = 3000    # per candidate


def batch_size() -> int:
    """Patterns per AI request (1 = the old one-pattern-per-conversation analyst)."""
    try:
        return min(12, max(1, int(os.getenv("QP_AI_TRIAGE_BATCH", str(DEFAULT_BATCH)))))
    except ValueError:
        return DEFAULT_BATCH


def _context(repo_local_path: str, candidate: dict[str, Any]) -> str:
    line = int(candidate.get("line_start", 1))
    end = int(candidate.get("line_end", line))
    text = read_file_lines(repo_local_path, candidate["file_path"], max(1, line - CONTEXT_LINES), end + CONTEXT_LINES)
    if not text.strip():
        text = str(candidate.get("code_snippet") or "")
    return text[:MAX_CONTEXT_CHARS]


def batch_prompt(repo_local_path: str, batch: list[dict[str, Any]], compliance_profile: str,
                 data_shelf_life_years: int) -> tuple[str, dict[str, dict[str, Any]]]:
    """The user message, and the short ids used in it (c1, c2, ...) mapped to their candidates."""
    ids = {f"c{i + 1}": c for i, c in enumerate(batch)}
    parts = [f"Compliance profile: {compliance_profile}. Data shelf-life horizon: {data_shelf_life_years} years.",
             f"{len(batch)} candidates follow; return one verdict for each id."]
    for cid, c in ids.items():
        impact = c.get("data_impact") or "unknown"
        if c.get("data_impact_reason"):
            impact += f" - {c['data_impact_reason']}"
        parts.append(
            f"### id: {cid}\n"
            f"- File: {c['file_path']} lines {c.get('line_start', 1)}-{c.get('line_end', c.get('line_start', 1))}"
            f" ({c.get('language', 'unknown')})\n"
            f"- Detected algorithm: {c.get('algorithm', 'Unknown')}\n"
            f"- Scanner detector/hint: {c.get('detector', 'regex')} | {c.get('context_hint', '')}\n"
            f"- Data impact (engine): {impact}\n"
            f"{wrap_untrusted(_context(repo_local_path, c), source=c['file_path'])}")
    return "\n\n".join(parts), ids


async def judge_batch(repo_local_path: str, batch: list[dict[str, Any]], compliance_profile: str,
                      data_shelf_life_years: int, router: LLMRouter, telemetry: CostTelemetry) -> dict[str, dict]:
    """Verdicts by candidate id. Candidates missing from the answer, or marked as needing more context, are left
    out (the caller investigates them on their own). Provider errors propagate."""
    prompt, ids = batch_prompt(repo_local_path, batch, compliance_profile, data_shelf_life_years)
    response = await router.fast(temperature=0.0).ainvoke(
        [SystemMessage(content=ANALYST_BATCH_SYSTEM_PROMPT), HumanMessage(content=prompt)])
    telemetry.record_response(response, tier="fast", router=router, label=f"analyst-batch:{len(batch)}")
    parsed = _extract_json_object(_content_to_text(response.content))
    items = parsed.get("verdicts") if isinstance(parsed, dict) else None
    out: dict[str, dict] = {}
    for item in items if isinstance(items, list) else []:
        if not isinstance(item, dict) or item.get("needs_more_context"):
            continue
        candidate = ids.get(str(item.get("id", "")).strip())
        if candidate is not None and str(candidate["id"]) not in out:
            out[str(candidate["id"])] = {k: v for k, v in item.items() if k not in ("id", "needs_more_context")}
    return out


async def _verdict_event(scan_id: str, finding: Finding, telemetry: CostTelemetry, how: str) -> None:
    label = "FALSE POSITIVE dismissed" if finding.is_false_positive else f"CONFIRMED ({finding.fix_tier.value})"
    await emit_event(
        scan_id=scan_id, event_type=TraceEventType.FINDING_VERDICT, stage="analyst",
        message=f"{label}: {finding.algorithm} in {finding.file_path}:{finding.line_start} ({how}) — "
                f"{finding.ai_reasoning[:140]}",
        payload={"finding_id": finding.id, "file_path": finding.file_path, "is_false_positive": finding.is_false_positive,
                 "algorithm": finding.algorithm, "fix_tier": finding.fix_tier.value,
                 "severity": finding.severity.value, "cost_usd": telemetry.total_cost_usd, "triage": how})


def _remembered(scan_id: str, candidate: dict[str, Any], verdict: dict[str, Any]) -> Finding:
    finding = _finding_from_verdict(scan_id, candidate, verdict)
    note = f"Verdict remembered from the AI's review on {verdict.get('_decided_at', 'an earlier scan')} (same code)."
    return finding.model_copy(update={"ai_reasoning": f"{note} {finding.ai_reasoning}".strip(),
                                      "fingerprint": candidate.get("fingerprint", "")})


async def triage_patterns(*, scan_id: str, org_id: str | None, repo_url: str, repo_local_path: str,
                          patterns: list[dict[str, Any]], ai_limit: int, compliance_profile: str,
                          data_shelf_life_years: int, router: LLMRouter, telemetry: CostTelemetry,
                          budget_ok: Callable[[], bool],
                          copies: dict[str, list[dict[str, Any]]] | None = None) -> dict[str, Finding]:
    """A verdict for every pattern (one representative per distinct code), by candidate id. `copies` (other hits
    with the same code, by representative id) are remembered with their representative's verdict, so a later
    scan where one copy changed still finds the others."""
    results: dict[str, Finding] = {}
    by_fp = {str(c.get("fingerprint") or ""): c for c in patterns if c.get("fingerprint")}
    remembered = await cached_verdicts(org_id, repo_url, list(by_fp), compliance_profile=compliance_profile,
                                       data_shelf_life_years=data_shelf_life_years) if org_id else {}
    for fp, verdict in remembered.items():
        c = by_fp[fp]
        try:
            results[str(c["id"])] = _remembered(scan_id, c, verdict)
        except Exception:  # noqa: BLE001 - an unusable old verdict just means asking again
            continue
        await _verdict_event(scan_id, results[str(c["id"])], telemetry, "remembered")

    remaining = [c for c in patterns if str(c["id"]) not in results]
    ai = remaining[:ai_limit] if router.is_configured else []
    local = remaining[len(ai):]
    fresh: dict[str, dict] = {}       # candidate id -> raw AI verdict, to remember
    individually: list[dict[str, Any]] = []
    provider_down: list[dict[str, Any]] = []

    if remembered:
        await emit_event(scan_id=scan_id, event_type=TraceEventType.STAGE, stage="analyst",
                         message=f"{len(results)} code patterns reuse the AI's verdict from earlier scans (same code); "
                                 f"{len(ai)} go to the AI now, {len(local)} to local heuristics",
                         payload={"remembered": len(results), "ai": len(ai), "heuristic": len(local)})

    size = batch_size()
    if size > 1 and ai:
        batches = [ai[i:i + size] for i in range(0, len(ai), size)]
        sem = asyncio.Semaphore(4)

        async def run(batch: list[dict[str, Any]]) -> None:
            async with sem:
                if not budget_ok():
                    local.extend(batch)
                    return
                t0 = time.perf_counter()
                where = ", ".join(f"{c['file_path']}:{c.get('line_start', 1)}" for c in batch[:3])
                await emit_event(scan_id=scan_id, event_type=TraceEventType.THOUGHT, stage="analyst",
                                 message=f"Investigating {len(batch)} code patterns in one request ({where}"
                                         f"{', ...' if len(batch) > 3 else ''})")
                try:
                    verdicts = await judge_batch(repo_local_path, batch, compliance_profile, data_shelf_life_years,
                                                 router, telemetry)
                except Exception as exc:
                    if not is_provider_error(exc):
                        raise
                    provider_down.extend(batch)
                    await emit_event(scan_id=scan_id, event_type=TraceEventType.OBSERVATION, stage="analyst",
                                     message=f"The AI provider didn't answer ({type(exc).__name__}); "
                                             f"{len(batch)} patterns judged by local heuristics")
                    return
                for c in batch:
                    verdict = verdicts.get(str(c["id"]))
                    if verdict is None:
                        individually.append(c)
                        continue
                    try:
                        finding = _finding_from_verdict(scan_id, c, verdict)
                    except Exception:  # noqa: BLE001 - malformed numbers etc.: look at it on its own
                        individually.append(c)
                        continue
                    results[str(c["id"])] = finding.model_copy(update={"fingerprint": c.get("fingerprint", "")})
                    fresh[str(c["id"])] = verdict
                    await _verdict_event(scan_id, results[str(c["id"])], telemetry,
                                         f"batch of {len(batch)}, {int((time.perf_counter() - t0) * 1000)} ms")

        await asyncio.gather(*(run(b) for b in batches))
    else:
        individually = list(ai)

    sem = asyncio.Semaphore(4)
    singles = [(c, True) for c in individually] + [(c, False) for c in local + provider_down]
    findings = await asyncio.gather(*(
        _investigate_single_candidate(scan_id=scan_id, repo_local_path=repo_local_path, candidate=c,
                                      compliance_profile=compliance_profile,
                                      data_shelf_life_years=data_shelf_life_years, router=router,
                                      telemetry=telemetry, semaphore=sem, use_ai=use_ai, budget_ok=budget_ok,
                                      verdict_sink=fresh)
        for c, use_ai in singles))
    for (c, _), finding in zip(singles, findings, strict=True):
        results[str(c["id"])] = finding

    if org_id:
        ids = {str(c["id"]): c for c in patterns}
        by_fingerprint: dict[str, dict] = {}
        for cid, verdict in fresh.items():
            if cid not in ids:
                continue
            for c in [ids[cid], *(copies or {}).get(cid, [])]:
                if c.get("fingerprint"):
                    by_fingerprint[str(c["fingerprint"])] = verdict
        await remember_verdicts(org_id, repo_url, by_fingerprint,
                                compliance_profile=compliance_profile, data_shelf_life_years=data_shelf_life_years,
                                scan_id=scan_id)
    return results
