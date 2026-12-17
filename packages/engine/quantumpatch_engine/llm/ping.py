# free signals: https://194-242-56-10.sslip.io/m/gh
"""Quick live connectivity & model listing check for configured .env LLM provider."""

from __future__ import annotations

import asyncio
import sys
import time

import httpx
from langchain_core.messages import HumanMessage

from quantumpatch_engine.llm.router import LLMRouter
from quantumpatch_engine.llm.telemetry import CostTelemetry


async def list_models(base_url: str, api_key: str, label: str) -> None:
    url = base_url.rstrip("/") + "/models"
    print(f"\n--- Available models at {label} ({url}) ---")
    async with httpx.AsyncClient(timeout=20) as client:
        resp = await client.get(url, headers={"Authorization": f"Bearer {api_key}"})
        if resp.status_code != 200:
            print(f"HTTP {resp.status_code}: {resp.text[:300]}")
            return
        data = resp.json().get("data", [])
        ids = sorted(str(m.get("id", "")) for m in data if m.get("id"))
        for mid in ids:
            print(f"  - {mid}")


async def main() -> None:
    router = LLMRouter()
    cfg = router.config
    print(f"Base URL       : {cfg.base_url}")
    print(f"Primary Keys   : {len(cfg.api_keys)} key(s)")
    print(f"Fast Model     : {cfg.fast_model}")
    print(f"Strong Model   : {cfg.strong_model}")
    print(f"Fallback Ready : {cfg.has_fallback} ({cfg.fallback_base_url or 'none'})")

    if not router.is_configured:
        print("\nERROR: Set LLM_API_KEYS (or LLM_API_KEY) in backend/.env first.")
        raise SystemExit(1)

    if "--list-models" in sys.argv:
        if cfg.api_keys:
            await list_models(cfg.base_url, cfg.api_keys[0], "PRIMARY")
        if cfg.has_fallback:
            await list_models(cfg.fallback_base_url, cfg.fallback_api_keys[0], "FALLBACK")
        return

    telemetry = CostTelemetry()

    for tier, client in (("fast", router.fast()), ("strong", router.strong())):
        t0 = time.perf_counter()
        resp = await client.ainvoke([HumanMessage(content='Reply with ONLY JSON: {"ok": true}')])
        ms = int((time.perf_counter() - t0) * 1000)
        cost = telemetry.record_response(resp, tier=tier, router=router, label=f"ping:{tier}")
        print(f"[{tier.upper()}] {ms}ms | cost=${cost:.6f} | reply={str(resp.content).strip()[:120]}")

    print(f"\nALL MODELS READY! Total ping cost: ${telemetry.total_cost_usd:.6f}")


if __name__ == "__main__":
    asyncio.run(main())
