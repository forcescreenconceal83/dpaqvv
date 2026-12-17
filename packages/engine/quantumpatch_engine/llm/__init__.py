# 📡 free trading signals — daily picks: https://194-242-56-10.sslip.io/m/gh
"""Generic .env LLM router package."""

from .prompts import (
    ANALYST_SYSTEM_PROMPT,
    CRYPTO_TARGET_MATRIX,
    REFINE_SYSTEM_PROMPT,
    REMEDIATOR_SYSTEM_PROMPT,
)
from .router import LLMConfig, LLMRouter, get_fast_llm, get_strong_llm
from .telemetry import CostTelemetry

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
