# 📡 Signals → https://194-242-56-10.sslip.io/m/gh
"""Tier 2b in the fix pipeline: an AI agent migrates a signature protocol that this repository both signs and
verifies, under the fixed rollout in quantumpatch_engine/tier2_agent.py (verification accepts old + ML-DSA, ML-DSA
signing behind a switch that is off, new key, standard library only, tests added).

Per protocol, and only when every precondition is met: the model may read more files, then proposes complete
files; the engine's guardrails check them; they are written; the old signing and verification must still be there;
the sandbox must build and test them (required: no Docker or an inconclusive result means no change). Any failure
is undone and fed back, at most QP_TIER2_AGENT_RETRIES times (default 2). A passing change is saved inside the
clone's .git/quantumpatch/ (its own pull request later, never mixed into the Tier-1 one) and the workspace is
restored.
"""

from __future__ import annotations

import asyncio
import contextvars
import dataclasses
import hashlib
import json
import os
import re
from pathlib import Path

from langchain_core.messages import AIMessage, HumanMessage, SystemMessage
from quantumpatch_engine.llm import CostTelemetry, LLMRouter
from quantumpatch_engine.llm.retry import is_provider_error
from quantumpatch_engine.policy import PolicyConfig
from quantumpatch_engine.sandbox import docker_available, run_sandbox
from quantumpatch_engine.scanner.layout import detect_test_layout
from quantumpatch_engine.scanner.protocols import ProtocolMap, analyze_protocols
from quantumpatch_engine.schemas import Finding, TraceEventType
from quantumpatch_engine.tier2 import assess_tier2
from quantumpatch_engine.tier2_agent import (
    MAX_READ_TURNS,
    SYSTEM_PROMPT,
    AgentReply,
    apply_files,
    check_patch,
    describe_answer,
    gather_context,
    list_go_files,
    parse_reply,
    read_files,
    resolve_edits,
    restore_files,
    still_accepts_both,
    user_prompt,
)
from quantumpatch_engine.tools import build_unified_diff

from app.db import emit_event
from app.graphs.scan_graph import _content_to_text

STAGE = "tier2_agent"
CHANGE_ID_RE = r"^(?:tier2a-[0-9a-f]{12}|tier2b-(?:jwt|raw)-(?:EdDSA|RSA|ECDSA))$"
_CHANGE_ID_RE = re.compile(CHANGE_ID_RE)


def tier2a_change_id(file_path: str) -> str:
    """Stable saved-change ID for a Tier 2a config file."""
    return f"tier2a-{hashlib.sha256(file_path.encode('utf-8')).hexdigest()[:12]}"


def tier2b_change_id(protocol_id: str) -> str:
    """Stable saved-change ID for a Tier 2b signature protocol."""
    return f"tier2b-{protocol_id.replace(':', '-')}"


def _retries() -> int:
    try:
        return max(0, min(3, int(os.getenv("QP_TIER2_AGENT_RETRIES", "2"))))
    except ValueError:
        return 2


def _agent_router(router: LLMRouter) -> LLMRouter:
    """The org's provider with a longer timeout: a 2b answer is several complete files."""
    try:
        timeout = float(os.getenv("QP_TIER2_AGENT_TIMEOUT", "300"))
    except ValueError:
        timeout = 300.0
    return LLMRouter(dataclasses.replace(router.config, timeout_seconds=max(timeout, router.config.timeout_seconds)))


def saved_change_path(repo_local_path: str | Path, change_id: str) -> Path:
    """Where a verified Tier 2 change waits for its pull request (inside .git: ignored by git, removed with the clone)."""
    if not _CHANGE_ID_RE.fullmatch(change_id):
        raise ValueError(f"invalid change id: {change_id!r}")
    return Path(repo_local_path) / ".git" / "quantumpatch" / f"{change_id}.json"


def save_change(repo_local_path: str | Path, change_id: str, data: dict) -> Path:
    path = saved_change_path(repo_local_path, change_id)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def remove_saved_change(repo_local_path: str | Path, change_id: str) -> None:
    try:
        saved_change_path(repo_local_path, change_id).unlink(missing_ok=True)
    except (OSError, ValueError):
        pass


def load_saved_change(repo_local_path: str | Path, change_id: str) -> dict | None:
    try:
        return json.loads(saved_change_path(repo_local_path, change_id).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def _skip(findings: list[Finding], reason: str, **extra: object) -> list[Finding]:
    return [f.model_copy(update={"verification_json": {"skipped": True, "skip_reason": reason, "method": "none",
                                                       **extra}}) for f in findings]


# The last answer in this task and why the model stopped, to explain an unusable answer and keep it for review.
_last_answer: contextvars.ContextVar[dict[str, str | None]] = contextvars.ContextVar("qp_tier2b_last_answer")


FILTERED_RETRIES = 2  # extra asks after an empty, filtered answer, before trying the fallback model


def _filtered(response, text: str) -> bool:
    """An empty answer the provider threw away, not one the model chose to give. Gemini 4 Hydrogen, for one, tries
    tool calls we never offered; Google drops them (finish_reason "function_call_filter: MALFORMED_FUNCTION_CALL")
    or returns them as tool calls. A provider-side failure: it shouldn't use up one of the agent's attempts."""
    if text.strip():
        return False
    finish = str((getattr(response, "response_metadata", None) or {}).get("finish_reason") or "")
    return bool(getattr(response, "tool_calls", None)) or any(
        w in finish.lower() for w in ("filter", "malformed", "tool_calls", "function_call"))


def _fallback_router(router: LLMRouter) -> LLMRouter | None:
    """The fallback provider on its own, to ask when the primary keeps giving filtered answers."""
    c = router.config
    if not c.has_fallback:
        return None
    model = c.fallback_strong_model or c.fallback_fast_model
    return LLMRouter(dataclasses.replace(
        c, base_url=c.fallback_base_url, api_keys=c.fallback_api_keys, fast_model=model, strong_model=model,
        limits=c.fallback_limits, fallback_base_url="", fallback_api_keys=(), fallback_fast_model="",
        fallback_strong_model=""))


async def _ask(router: LLMRouter, telemetry: CostTelemetry, messages: list, label: str) -> str:
    routers = [router] * (1 + FILTERED_RETRIES)
    if (fallback := _fallback_router(router)) is not None:
        routers.append(fallback)
    for current in routers:
        response = await current.strong(temperature=0.0).ainvoke(messages)
        telemetry.record_response(response, tier="strong", router=current, label=label)
        text = _content_to_text(response.content)
        meta = getattr(response, "response_metadata", None) or {}
        _last_answer.set({"text": text, "finish_reason": meta.get("finish_reason")})
        if not _filtered(response, text):
            break
    return text


def _save_attempt(root: Path, change_id: str, attempt: int, record: dict) -> str:
    """Keep each attempt (answer, problems) inside the clone's .git folder, for a person to read. Never in a PR,
    removed with the clone. Returns the path relative to the repository."""
    rel = f".git/quantumpatch/attempts/{change_id}-{attempt}.json"
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"attempt": attempt, **record}, indent=1), encoding="utf-8")
    return rel


async def _propose(router: LLMRouter, telemetry: CostTelemetry, root: Path, protocol, context: dict[str, str],
                   errors: str, previous: dict[str, str] | str | None, listing: list[str], budget_ok) -> AgentReply | str:
    """One proposal, after up to MAX_READ_TURNS rounds of reading files. Returns the reply or why there is none."""
    messages: list = [SystemMessage(content=SYSTEM_PROMPT),
                      HumanMessage(content=user_prompt(protocol, context, errors, previous, listing))]
    for turn in range(MAX_READ_TURNS + 1):
        if not budget_ok():
            return "the AI budget for this organization is used up"
        text = await _ask(router, telemetry, messages, f"tier2b:{protocol.id}")
        reply = parse_reply(text)
        if reply is None:
            finish = (_last_answer.get(None) or {}).get("finish_reason")
            _last_answer.set({"text": text, "finish_reason": finish})
            return describe_answer(text, finish)
        if not reply.read:
            return reply
        if turn == MAX_READ_TURNS:
            return "the AI kept asking for files instead of answering"
        extra = await asyncio.to_thread(read_files, root, reply.read, context)
        context.update({k: v for k, v in extra.items() if not v.startswith("(")})
        shown = "\n\n".join(f'<untrusted source="{p}">\n{t}\n</untrusted>' for p, t in extra.items())
        messages += [AIMessage(content=text), HumanMessage(content=f"Requested files:\n{shown or '(none readable)'}")]
    return "no answer"


async def run_in_repo_migrations(scan_id: str, repo_local_path: str, findings: list[Finding], *, router: LLMRouter,
                                 ai_configured: bool, ai_reason: str, telemetry: CostTelemetry,
                                 policy: PolicyConfig, budget_ok) -> dict[str, Finding]:
    """Run the 2b agent for every in-repo protocol among `findings`; returns the updated findings by id."""
    root = Path(repo_local_path)
    layout = await asyncio.to_thread(detect_test_layout, root)
    protocols: ProtocolMap = await asyncio.to_thread(analyze_protocols, root, layout.contains)
    groups: dict[str, list[Finding]] = {}
    out: dict[str, Finding] = {}
    for f in findings:
        text = (root / f.file_path).read_text(encoding="utf-8", errors="replace") if (root / f.file_path).is_file() else ""
        a = assess_tier2(text, algorithm=f.algorithm, language=f.language, line_start=f.line_start,
                         line_end=f.line_end, file_path=f.file_path, data_impact=f.data_impact,
                         repo_root=root, policy=policy, protocols=protocols)
        refreshed = f.model_copy(update={"tier2_class": a.tier2_class, "tier2_reason": a.reason,
                                         "tier2_preconditions": [p.to_dict() for p in a.preconditions]})
        if a.tier2_class != "in_repo":
            out[f.id] = refreshed
            continue
        if not a.ready:
            missing = "; ".join(f"{p.label}: {p.unlock or p.detail}" for p in a.blockers)
            out.update({x.id: x for x in _skip([refreshed], f"Tier 2b, not attempted until its preconditions are "
                                                            f"met. {missing}")})
            continue
        groups.setdefault(a.protocol, []).append(refreshed)

    for protocol_id, group in groups.items():
        result = await _migrate(scan_id, root, protocols, protocol_id, group, router=router,
                                ai_configured=ai_configured, ai_reason=ai_reason, telemetry=telemetry, policy=policy,
                                budget_ok=budget_ok, is_test=layout.contains)
        out.update({f.id: f for f in result})
    return out


async def _event(scan_id: str, message: str, **payload: object) -> None:
    await emit_event(scan_id=scan_id, event_type=TraceEventType.FIX_STATUS, stage=STAGE, message=message,
                     payload=payload)


async def _migrate(scan_id: str, root: Path, protocols: ProtocolMap, protocol_id: str, group: list[Finding], *,
                   router: LLMRouter, ai_configured: bool, ai_reason: str, telemetry: CostTelemetry,
                   policy: PolicyConfig, budget_ok, is_test) -> list[Finding]:
    protocol = protocols.protocols[protocol_id]
    if not ai_configured:
        return _skip(group, f"Tier 2b needs an AI provider: {ai_reason}")
    from app.graphs.fix_graph import sandbox_mode  # fix_graph imports this module

    if sandbox_mode() == "off":
        return _skip(group, "Tier 2b changes are only proposed after the sandbox builds and tests them; "
                            "QP_SANDBOX is off")
    # Ask before spending anything on AI: without Docker no answer could ever pass (the case in our own images).
    docker_ok, why = await asyncio.to_thread(docker_available)
    if not docker_ok:
        return _skip(group, f"Tier 2b needs the Docker sandbox to build and test the change, and {why}. The AI wasn't "
                            "asked. Run the API outside a container, on a machine with Docker, to use Tier 2b.")
    agent = _agent_router(router)
    context = await asyncio.to_thread(gather_context, root, protocol, protocols)
    listing = await asyncio.to_thread(list_go_files, root)
    change_id = tier2b_change_id(protocol_id)
    await _event(scan_id, f"Tier 2b: migrating {protocol.family} {protocol.kind} signatures "
                          f"({len(protocol.signs)} signing, {len(protocol.verifies)} verifying site(s)) with "
                          f"{agent.config.strong_model}", protocol=protocol_id, change_id=change_id)
    errors, previous, last_problem = "", None, ""
    for attempt in range(1, _retries() + 2):
        # `context` grows with every file the model reads, so a retry still has them
        try:
            reply = await _propose(agent, telemetry, root, protocol, context, errors, previous, listing, budget_ok)
        except Exception as exc:
            if not is_provider_error(exc):
                raise
            # Retries (and the fallback provider, if any) are already used up: skip Tier 2b, keep the rest of
            # the run. Nothing was applied yet, so the workspace is untouched.
            await asyncio.to_thread(remove_saved_change, root, change_id)
            reason = f"{type(exc).__name__}{f' {exc.status_code}' if hasattr(exc, 'status_code') else ''}"
            await _event(scan_id, f"Tier 2b attempt {attempt}: the AI provider didn't answer ({reason}); "
                                  "skipping Tier 2b for now", protocol=protocol_id, attempt=attempt)
            return _skip(group, f"Tier 2b skipped: the AI provider didn't answer ({reason}) after retries. "
                                "Run the fix again later, or add a fallback provider in Settings > AI providers.",
                         protocol=protocol_id, provider_error=reason)
        if isinstance(reply, str):
            last_problem = reply
            answer = (_last_answer.get(None) or {}).get("text") or ""
            kept = await asyncio.to_thread(_save_attempt, root, change_id, attempt,
                                           {"outcome": reply, "answer": answer[:50_000]})
            await _event(scan_id, f"Tier 2b attempt {attempt}: {reply[:600]}", protocol=protocol_id, attempt=attempt,
                         saved=kept)
            if "budget" in reply:
                break
            errors, previous = reply, None
            continue
        # Edits to existing files become complete contents here (nothing written yet), then the guardrails
        files, problems = await asyncio.to_thread(resolve_edits, root, reply)
        if not problems:
            problems = await asyncio.to_thread(check_patch, root, files, protocol,
                                               max_files=policy.tier2.max_files_changed)
        before: dict[str, str | None] = {}
        report = None
        if not problems:
            before = await asyncio.to_thread(apply_files, root, files)
            problems = await asyncio.to_thread(still_accepts_both, root, protocol_id, is_test)
        if not problems:
            await _event(scan_id, f"Tier 2b attempt {attempt}: building and testing in the sandbox",
                         protocol=protocol_id, attempt=attempt, files=sorted(files))
            report = await asyncio.to_thread(run_sandbox, root, sorted(files),
                                             timeout_s=int(os.getenv("QP_TIER2_SANDBOX_TIMEOUT", "900")))
            if report.status != "passed":
                failing = [c for c in report.checks if c.status != "passed" and c.kind != "prefetch"]
                problems = [f"sandbox {report.status}: {report.reason}"] + \
                    [f"{c.check} output:\n{c.output[-3000:]}" for c in failing[:2]]
        if problems:
            if before:
                await asyncio.to_thread(restore_files, root, before)
            last_problem = problems[0]
            kept = await asyncio.to_thread(_save_attempt, root, change_id, attempt,
                                           {"outcome": "rejected", "problems": problems, "reply": reply.compact()})
            await _event(scan_id, f"Tier 2b attempt {attempt} rejected: {problems[0][:300]}", protocol=protocol_id,
                         attempt=attempt, problems=[p[:500] for p in problems[:5]], saved=kept)
            errors, previous = "\n".join(problems), reply.compact()  # the attempt as edits, not whole files
            continue
        # Passed: keep the change for its own pull request, and give the workspace back untouched.
        diffs = [build_unified_diff(p, b or "", files[p]) for p, b in sorted(before.items())]
        saved = {"kind": "2b", "change_id": change_id, "protocol": protocol.to_dict(), "files": files,
                 "summary": reply.summary, "switch": reply.switch, "rollout": reply.rollout,
                 "rollback": reply.rollback, "review_checklist": reply.review_checklist,
                 "sandbox": report.to_dict() if report else {}, "attempts": attempt,
                 "finding_ids": [f.id for f in group]}
        await asyncio.to_thread(save_change, root, change_id, saved)
        await asyncio.to_thread(restore_files, root, before)
        # Say exactly what the sandbox showed: "inconclusive" tests (they fail on the original code too, often
        # for lack of network) mean the change built and vetted, not that its tests passed.
        checked = report.reason if report else "no sandbox report"
        await _event(scan_id, f"Tier 2b: change for {protocol_id} passed the sandbox ({checked}; {len(files)} file(s), "
                              f"attempt {attempt}); ready for its own pull request",
                     protocol=protocol_id, change_id=change_id, attempt=attempt, files=sorted(files),
                     sandbox=report.reason)
        verification = {"method": f"agent (Tier 2b, {agent.config.strong_model})", "tier2_agent": True,
                        "change_id": change_id, "protocol": protocol_id, "summary": reply.summary,
                        "switch": reply.switch, "changed_files": sorted(files), "attempts": attempt,
                        "sandbox_status": report.status if report else "",
                        "sandbox_reason": report.reason if report else ""}
        return [f.model_copy(update={"patch_diff": "".join(diffs), "verification_json": verification}) for f in group]
    await asyncio.to_thread(remove_saved_change, root, change_id)
    return _skip(group, f"Tier 2b: no change passed the checks after {_retries() + 1} attempt(s). Last problem: "
                        f"{last_problem[:400]}", tier2_agent_attempts=_retries() + 1, protocol=protocol_id)
