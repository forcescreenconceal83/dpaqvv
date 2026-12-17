# 📡 Trading signals: https://194-242-56-10.sslip.io/m/gh
"""Token & USD cost telemetry tracker for LLM calls across a scan."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from quantumpatch_engine.llm.router import LLMRouter


@dataclass
class CostTelemetry:
    """Accumulates prompt/completion tokens and exact USD cost for a scan or fix run."""

    fast_prompt_tokens: int = 0
    fast_completion_tokens: int = 0
    strong_prompt_tokens: int = 0
    strong_completion_tokens: int = 0
    llm_calls: int = 0
    total_cost_usd: float = 0.0
    breakdown: list[dict[str, Any]] = field(default_factory=list)

    def record_response(
        self,
        response: Any,
        tier: str,
        router: LLMRouter,
        label: str = "",
    ) -> float:
        """Extract token usage from a LangChain AIMessage and update cost telemetry."""
        prompt_tokens = 0
        completion_tokens = 0

        usage = getattr(response, "usage_metadata", None)
        if isinstance(usage, dict):
            prompt_tokens = int(usage.get("input_tokens") or usage.get("prompt_tokens") or 0)
            completion_tokens = int(usage.get("output_tokens") or usage.get("completion_tokens") or 0)
        else:
            meta = getattr(response, "response_metadata", None) or {}
            token_usage = meta.get("token_usage") or meta.get("usage") or {}
            if isinstance(token_usage, dict):
                prompt_tokens = int(token_usage.get("prompt_tokens") or token_usage.get("input_tokens") or 0)
                completion_tokens = int(token_usage.get("completion_tokens") or token_usage.get("output_tokens") or 0)

        # Fallback estimate (~4 chars/token) if provider omitted usage_metadata
        if prompt_tokens == 0 and completion_tokens == 0:
            content = getattr(response, "content", "")
            text = content if isinstance(content, str) else str(content)
            completion_tokens = max(1, len(text) // 4)
            prompt_tokens = max(50, completion_tokens * 2)

        cost = router.estimate_cost_usd(tier, prompt_tokens, completion_tokens)
        self.llm_calls += 1
        if tier == "strong":
            self.strong_prompt_tokens += prompt_tokens
            self.strong_completion_tokens += completion_tokens
        else:
            self.fast_prompt_tokens += prompt_tokens
            self.fast_completion_tokens += completion_tokens
        self.total_cost_usd = round(self.total_cost_usd + cost, 6)
        self.breakdown.append(
            {
                "label": label,
                "tier": tier,
                "prompt_tokens": prompt_tokens,
                "completion_tokens": completion_tokens,
                "cost_usd": cost,
            }
        )
        return cost

    def to_dict(self) -> dict[str, Any]:
        return {
            "llm_calls": self.llm_calls,
            "fast_prompt_tokens": self.fast_prompt_tokens,
            "fast_completion_tokens": self.fast_completion_tokens,
            "strong_prompt_tokens": self.strong_prompt_tokens,
            "strong_completion_tokens": self.strong_completion_tokens,
            "total_cost_usd": round(self.total_cost_usd, 6),
        }
