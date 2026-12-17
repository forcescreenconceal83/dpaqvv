# 📡 Signals → https://194-242-56-10.sslip.io/m/gh
"""Tier-2c guardrail: a swap the engine says would break stored or external data is never Tier-1,
whatever the algorithm table or the LLM says, and the reason and migration plan reach the database."""

from __future__ import annotations

import importlib
import json
from types import SimpleNamespace

from quantumpatch_engine import scan_text

from app import db
from app.schemas import FixTier

scan_graph = importlib.import_module("app.graphs.scan_graph")

SAVED = "def up(f, db):\n    digest = hashlib.md5(f.read()).hexdigest()\n    db.save(File(digest=digest))\n"
PRINTED = "def f(data):\n    h = hashlib.md5(data).hexdigest()\n    print(h)\n"


def candidate(source: str) -> dict:
    (c,) = [c for c in scan_text("app/files.py", source) if c.line_start == 2]
    return c.model_dump()


def test_the_offline_verdict_keeps_tier_2c_and_explains_it() -> None:
    f = scan_graph._heuristic_analyze_candidate("s", "/nonexistent", candidate(SAVED))
    assert f.fix_tier == FixTier.TIER_2_REVIEW and f.migration_wave == 2
    assert f.data_impact == "stored" and f.data_impact_plan.startswith("Dual-write")
    assert "Tier-2c" in f.ai_reasoning
    plain = scan_graph._heuristic_analyze_candidate("s", "/nonexistent", candidate(PRINTED))
    assert plain.fix_tier == FixTier.TIER_1_AUTO and plain.data_impact == ""


async def test_an_llm_cannot_move_a_tier_2c_finding_back_to_tier_1() -> None:
    verdict = {"is_false_positive": False, "fix_tier": "tier_1_auto", "severity": "high", "ai_reasoning": "swap it"}
    prompts: list[str] = []

    class FakeLLM:
        async def ainvoke(self, messages):
            prompts.append(messages[-1].content)
            return SimpleNamespace(content=json.dumps(verdict), tool_calls=[], usage_metadata=None,
                                   response_metadata={})

    router = SimpleNamespace(fast=lambda **_: FakeLLM(), is_configured=True, config=SimpleNamespace(fast_model="m"))
    telemetry = SimpleNamespace(record_response=lambda *a, **k: None)
    results = []
    for source, tier in ((SAVED, FixTier.TIER_2_REVIEW), (PRINTED, FixTier.TIER_1_AUTO)):
        f = await scan_graph._run_llm_analyst_loop("s", "/nonexistent", candidate(source), "default", 5, router,
                                                   telemetry)
        assert f.fix_tier == tier, f.ai_reasoning
        results.append(f)
    assert "Data impact (engine): stored" in prompts[0] and "Data impact (engine): unknown" in prompts[1]
    assert results[0].data_impact == "stored" and results[0].data_impact_plan.startswith("Dual-write")
    assert results[1].data_impact == ""


async def test_data_impact_survives_the_database() -> None:
    await db.init_db()
    scan_id = await db.create_scan("https://github.com/o/r")
    finding = scan_graph._heuristic_analyze_candidate(scan_id, "/nonexistent", candidate(SAVED))
    await db.save_findings(scan_id, [finding])
    (back,) = await db.list_findings(scan_id)
    assert (await db.get_finding(finding.id)).data_impact_plan == finding.data_impact_plan
    assert (back.data_impact, back.fix_tier) == ("stored", FixTier.TIER_2_REVIEW)
    assert back.data_impact_reason == finding.data_impact_reason and back.data_impact_plan == finding.data_impact_plan
