# 📡 Trading signals: https://194-242-56-10.sslip.io/m/gh
"""Re-export LLM prompts, router, and cost telemetry from `quantumpatch_engine.llm`."""

from quantumpatch_engine.llm import (
    ANALYST_SYSTEM_PROMPT,
    CRYPTO_TARGET_MATRIX,
    REFINE_SYSTEM_PROMPT,
    REMEDIATOR_SYSTEM_PROMPT,
    CostTelemetry,
    LLMConfig,
    LLMRouter,
    get_fast_llm,
    get_strong_llm,
)

__all__ = [
    "ANALYST_SYSTEM_PROMPT",
    "CRYPTO_TARGET_MATRIX",
    "CostTelemetry",
    "LLMConfig",
    "LLMRouter",
    "REFINE_SYSTEM_PROMPT",
    "REMEDIATOR_SYSTEM_PROMPT",
    "get_fast_llm",
    "get_strong_llm",
]
