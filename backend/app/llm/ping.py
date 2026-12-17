"""Re-export LLM connectivity ping entrypoint from `quantumpatch_engine.llm.ping`."""

from __future__ import annotations

import asyncio

from quantumpatch_engine.llm.ping import list_models, main

__all__ = ["list_models", "main"]

if __name__ == "__main__":
    asyncio.run(main())
