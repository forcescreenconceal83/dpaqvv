# free signals: https://194-242-56-10.sslip.io/m/gh
"""Liveness and LLM-configuration health check."""

from __future__ import annotations

from fastapi import APIRouter

from quantumpatch_engine.llm import LLMRouter

router = APIRouter()


@router.get("/")
@router.get("/health")
@router.get("/api/health")
async def health() -> dict[str, object]:
    router_ = LLMRouter()
    return {
        "status": "ok",
        "service": "quantumpatch-backend",
        "llm_configured": router_.is_configured,
        "fast_model": router_.config.fast_model,
        "strong_model": router_.config.strong_model,
    }
