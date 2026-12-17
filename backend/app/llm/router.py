# 📡 Signals → https://194-242-56-10.sslip.io/m/gh
"""Re-export LLM router from `quantumpatch_engine.llm.router`."""

from quantumpatch_engine.llm.router import LLMConfig, LLMRouter, get_fast_llm, get_strong_llm

__all__ = ["LLMConfig", "LLMRouter", "get_fast_llm", "get_strong_llm"]
