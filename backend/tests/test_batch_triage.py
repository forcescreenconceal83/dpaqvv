"""Fewer AI requests per scan: several code patterns per request, remembered verdicts for unchanged code, and
the single tool-using analyst only for what a batch couldn't settle."""

from __future__ import annotations

import importlib
import json
import re
from datetime import timedelta
from pathlib import Path

import httpx
import openai
import pytest
from langchain_core.messages import AIMessage
from langchain_core.runnables import RunnableLambda
from quantumpatch_engine.llm.router import LLMConfig, LLMRouter
from sqlalchemy import update

from app import db
from app.db import triage_cache
from app.db.session import _get_sessionmaker
from app.graphs import batch_triage
from app.models import TriageVerdict
from app.schemas import FixTier
from app.security import utcnow
from tests.test_full_inventory import make_repo

scan_graph = importlib.import_module("app.graphs.scan_graph")

VERDICT = {"is_false_positive": False, "severity": "high", "algorithm": "MD5", "standard_ref": "NIST SP 800-131A",
           "fix_tier": "tier_1_auto", "recommended_target": "SHA-256", "vulnerability_score": 7,
           "urgency_score": 6, "exposure_score": 5, "data_context": "integrity check of uploads",
           "ai_reasoning": "MD5 used to fingerprint uploaded files."}


class ScriptedAI:
    """Answers batch requests: by default one verdict per id in the prompt. Records every request."""

    def __init__(self) -> None:
        self.prompts: list[str] = []
        self.answer = self.verdict_for_every_id

    @staticmethod
    def verdict_for_every_id(prompt: str) -> str:
        return json.dumps({"verdicts": [{"id": i, "needs_more_context": False, **VERDICT}
                                        for i in re.findall(r"### id: (c\d+)", prompt)]})

    async def __call__(self, messages, config=None):
        prompt = messages[-1].content
        self.prompts.append(prompt)
        return AIMessage(content=self.answer(prompt),
                         usage_metadata={"input_tokens": 100, "output_tokens": 50, "total_tokens": 150})


class ScriptedRouter(LLMRouter):
    def __init__(self, ai: ScriptedAI) -> None:
        super().__init__(LLMConfig(
            base_url="https://ai.example.com/v1", api_keys=("k",), fast_model="fast-1", strong_model="strong-1",
            fallback_base_url="", fallback_api_keys=(), fallback_fast_model="", fallback_strong_model="",
            fast_input_cost_per_1m=1.0, fast_output_cost_per_1m=1.0, strong_input_cost_per_1m=1.0,
            strong_output_cost_per_1m=1.0, timeout_seconds=5))
        self.ai = ai

    def fast(self, temperature: float = 0.0, tools=None):
        return RunnableLambda(lambda v: None, afunc=self.ai)


@pytest.fixture
def ai(monkeypatch: pytest.MonkeyPatch) -> ScriptedAI:
    script = ScriptedAI()

    async def access_for(scan_id):
        from app.llm_access import OrgLLM

        meta = await db.get_scan_tenant_meta(scan_id)
        return OrgLLM(router=ScriptedRouter(script), source="org", reason="", org_id=meta["org_id"])

    monkeypatch.setattr(scan_graph, "llm_for_scan", access_for)
    return script


@pytest.fixture
def singles(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """The single tool-using analyst: records which candidates reach it, answers with the heuristic."""
    seen: list[str] = []

    async def single(*, scan_id, repo_local_path, candidate, **_):
        seen.append(candidate["id"])
        return scan_graph._heuristic_analyze_candidate(scan_id, repo_local_path, candidate)

    monkeypatch.setattr(scan_graph, "_run_llm_analyst_loop", single)
    return seen


async def analyse(repo: Path, repo_url: str = "https://github.com/o/r", org_id: str | None = None,
                  shelf: int = 10) -> tuple[str, list[dict], list[dict]]:
    await db.init_db()
    scan_id = await db.create_scan(repo_url, org_id=org_id, data_shelf_life_years=shelf)
    state = {"scan_id": scan_id, "repo_local_path": str(repo), "repo_url": repo_url, "data_shelf_life_years": shelf}
    candidates = (await scan_graph.scanner_node(state))["candidates"]
    findings = (await scan_graph.analyst_node({**state, "candidates": candidates}))["findings"]
    return scan_id, candidates, findings


async def test_patterns_are_judged_several_per_request(tmp_path: Path, ai: ScriptedAI, singles: list[str]) -> None:
    make_repo(tmp_path)
    scan_id, candidates, findings = await analyse(tmp_path)
    assert len(findings) == len(candidates)
    assert sorted(len(re.findall(r"### id: ", p)) for p in ai.prompts) == [3, 6, 6, 6]  # 21 patterns: 4 requests
    assert singles == []
    prompt = ai.prompts[0]
    assert "<untrusted_code" in prompt and "hashes.py" in prompt and "Data shelf-life horizon: 10 years" in prompt
    md5 = [f for f in findings if f["file_path"] == "app/hashes.py" and not f["is_false_positive"]]
    assert md5 and all(f["data_context"] == "integrity check of uploads" for f in md5)
    events = [e.message for e in await db.list_trace_events(scan_id)]
    assert any("Investigating 6 code patterns in one request" in m for m in events)


async def test_unclear_or_missing_answers_get_a_closer_look(tmp_path: Path, ai: ScriptedAI,
                                                            singles: list[str]) -> None:
    def partial(prompt: str) -> str:
        ids = re.findall(r"### id: (c\d+)", prompt)
        out = [{"id": ids[0], "needs_more_context": True, **VERDICT}]           # unclear: look closer
        out += [{"id": i, **VERDICT} for i in ids[2:]]                          # ids[1] left out
        out += [{"id": "c99", **VERDICT}, "junk"]                               # unknown id, garbage: ignored
        return json.dumps({"verdicts": out})

    ai.answer = partial
    make_repo(tmp_path)
    _, candidates, findings = await analyse(tmp_path)
    assert len(findings) == len(candidates) and len(singles) == 2 * len(ai.prompts)


async def test_an_unreadable_batch_answer_falls_back_to_single_looks(tmp_path: Path, ai: ScriptedAI,
                                                                     singles: list[str]) -> None:
    ai.answer = lambda prompt: "Sure! Here are my thoughts: ..."
    make_repo(tmp_path)
    _, candidates, findings = await analyse(tmp_path)
    assert len(singles) == 21 and len(findings) == len(candidates)


async def test_a_provider_that_doesnt_answer_means_local_heuristics(tmp_path: Path, ai: ScriptedAI,
                                                                     singles: list[str]) -> None:
    def busy(prompt):
        raise openai.RateLimitError("quota", response=httpx.Response(429, request=httpx.Request("POST", "https://x")),
                                    body=None)

    ai.answer = busy
    make_repo(tmp_path)
    scan_id, candidates, findings = await analyse(tmp_path)
    assert singles == [] and len(findings) == len(candidates)  # no more AI calls after the provider gave up
    assert any("didn't answer (RateLimitError)" in e.message for e in await db.list_trace_events(scan_id))


async def test_bugs_in_batch_handling_are_not_hidden(tmp_path: Path, ai: ScriptedAI, singles) -> None:
    def broken(prompt):
        raise KeyError("a bug")

    ai.answer = broken
    make_repo(tmp_path)
    with pytest.raises(KeyError):
        await analyse(tmp_path)


async def test_a_rescan_of_unchanged_code_reuses_the_verdicts(tmp_path: Path, ai: ScriptedAI, singles) -> None:
    make_repo(tmp_path)
    await analyse(tmp_path)
    first = len(ai.prompts)
    scan_id, candidates, findings = await analyse(tmp_path)
    assert len(ai.prompts) == first                                   # no AI request the second time
    assert len(findings) == len(candidates)
    reused = [f for f in findings if f["ai_reasoning"].startswith("Verdict remembered from the AI's review")]
    assert len(reused) >= 21 and all(f["data_context"] == "integrity check of uploads" for f in reused)

    # Changed code is asked about again; the rest stays remembered
    (tmp_path / "app" / "copy_a.py").write_text("import hashlib\nsig = hashlib.sha1(b'other').hexdigest()\n")
    await analyse(tmp_path)
    assert len(ai.prompts) == first + 1 and len(re.findall(r"### id: ", ai.prompts[-1])) == 1


async def test_remembered_verdicts_stay_within_the_org_repo_and_settings(tmp_path: Path, ai: ScriptedAI,
                                                                         singles) -> None:
    make_repo(tmp_path)
    await analyse(tmp_path)
    base = len(ai.prompts)
    other = await db.create_org(name="Other", slug="other")
    await analyse(tmp_path, org_id=other["id"])                       # another tenant: asks again
    assert len(ai.prompts) == base * 2
    await analyse(tmp_path, repo_url="https://github.com/o/fork")     # another repository: asks again
    assert len(ai.prompts) == base * 3
    await analyse(tmp_path, shelf=25)                                 # another shelf life: asks again
    assert len(ai.prompts) == base * 4


async def test_old_or_outdated_verdicts_are_not_used(tmp_path: Path, ai: ScriptedAI, singles, monkeypatch) -> None:
    make_repo(tmp_path)
    await analyse(tmp_path)
    base = len(ai.prompts)
    _, maker = _get_sessionmaker()
    async with maker() as s:
        await s.execute(update(TriageVerdict).values(created_at=utcnow() - timedelta(days=31)))
        await s.commit()
    await analyse(tmp_path)                                           # older than 30 days: asked again
    assert len(ai.prompts) == base * 2
    monkeypatch.setattr(triage_cache, "VERDICT_VERSION", "2")         # the prompt changed: asked again
    await analyse(tmp_path)
    assert len(ai.prompts) == base * 3
    monkeypatch.setenv("QP_AI_VERDICT_CACHE_DAYS", "0")               # remembering off: always asked
    await analyse(tmp_path)
    await analyse(tmp_path)
    assert len(ai.prompts) == base * 5


async def test_patterns_over_the_ai_limit_also_get_remembered_verdicts(tmp_path: Path, ai: ScriptedAI, singles,
                                                                       monkeypatch) -> None:
    make_repo(tmp_path)
    await analyse(tmp_path)
    monkeypatch.setenv("QP_AI_TRIAGE_LIMIT", "0")
    _, _, findings = await analyse(tmp_path)
    assert sum(f["ai_reasoning"].startswith("Verdict remembered") for f in findings) >= 21


def test_remembered_verdicts_pass_the_same_guards() -> None:
    """An old verdict can't make an RSA (Shor-broken) finding a Tier-1 auto-fix."""
    candidate = {"id": "x", "file_path": "a.py", "line_start": 3, "line_end": 3, "language": "python",
                 "algorithm": "RSA", "code_snippet": "rsa.generate_private_key()", "fingerprint": "fp"}
    finding = batch_triage._remembered("s1", candidate, {**VERDICT, "algorithm": "RSA", "_decided_at": "2026-12-01"})
    assert finding.fix_tier == FixTier.TIER_2_REVIEW
    assert finding.ai_reasoning.startswith("Verdict remembered from the AI's review on 2026-12-01")


async def test_an_exhausted_budget_sends_batches_to_local_heuristics(tmp_path: Path, ai: ScriptedAI, singles,
                                                                     monkeypatch) -> None:
    from app.llm_access import OrgLLM

    monkeypatch.setattr(OrgLLM, "usable", lambda self, telemetry=None: False)
    make_repo(tmp_path)
    _, candidates, findings = await analyse(tmp_path)
    assert ai.prompts == [] and singles == [] and len(findings) == len(candidates)


@pytest.mark.parametrize("raw, size", [("", 6), ("1", 1), ("8", 8), ("50", 12), ("0", 1), ("x", 6)])
def test_batch_size_setting(monkeypatch, raw, size) -> None:
    monkeypatch.setenv("QP_AI_TRIAGE_BATCH", raw) if raw else monkeypatch.delenv("QP_AI_TRIAGE_BATCH", raising=False)
    assert batch_triage.batch_size() == size
