# 📡 free trading signals — daily picks: https://194-242-56-10.sslip.io/m/gh
"""Retry AI calls that failed for a passing reason (busy provider, rate limit, timeout), waiting longer each time.

Free and cheap tiers answer "429 too many requests" or "503 overloaded" often. One such answer shouldn't fail a
whole scan or fix run, so a call is tried again after a wait:

- the provider's own hint first (`retry-after-ms` / `retry-after` headers, or Gemini's `retryDelay` in the error);
- otherwise exponential backoff with jitter (2 s, 4 s, 8 s, ... capped at QP_LLM_RETRY_MAX_WAIT).

If the provider asks for a longer wait than the cap (a daily quota, typically), waiting is pointless: the error is
raised at once, so a configured backup provider takes over. Timeouts are retried only once, since each can take
minutes. Errors that won't change on a retry (bad key, bad request, too large) are raised immediately.

QP_LLM_RETRIES          retries after the first try (default 3, 0 disables)
QP_LLM_RETRY_MAX_WAIT   longest single wait in seconds (default 60)

A listener can be set for the current task (`wait_listener`) to tell the person what is happening.
"""

from __future__ import annotations

import asyncio
import contextvars
import email.utils
import logging
import os
import random
import re
import time
from typing import Any, Awaitable, Callable

import httpx
from langchain_core.runnables import Runnable, RunnableLambda

logger = logging.getLogger("quantumpatch.llm")

RETRYABLE_STATUS = {408, 409, 425, 429, 500, 502, 503, 504, 529}
_RETRY_DELAY_RE = re.compile(r"""retryDelay['"]?\s*:\s*['"]?(\d+(?:\.\d+)?)s""")

# async callable(message, wait_seconds, attempt) set by a scan or fix run to show waits in its trace
wait_listener: contextvars.ContextVar[Callable[[str, float, int], Awaitable[None]] | None] = contextvars.ContextVar(
    "qp_llm_wait_listener", default=None)


def _env_number(name: str, default: float) -> float:
    try:
        return float(os.getenv(name, ""))
    except ValueError:
        return default


def max_retries() -> int:
    return max(0, int(_env_number("QP_LLM_RETRIES", 3)))


def max_wait() -> float:
    return max(1.0, _env_number("QP_LLM_RETRY_MAX_WAIT", 60.0))


def _status(exc: BaseException) -> int | None:
    code = getattr(exc, "status_code", None)
    return code if isinstance(code, int) else None


def _openai():
    try:
        import openai
    except ImportError:  # pragma: no cover - the ai extra installs it
        return None
    return openai


def is_timeout(exc: BaseException) -> bool:
    oa = _openai()
    return isinstance(exc, (asyncio.TimeoutError, TimeoutError, httpx.TimeoutException)) or bool(
        oa and isinstance(exc, oa.APITimeoutError))


def is_transient(exc: BaseException) -> bool:
    """True for failures a later try may not hit: rate limits, overload, server errors, timeouts, dropped
    connections. False for a bad key, a bad or too large request, an unknown model. Checked by type, so the
    subclasses LangChain raises (OpenAIRateLimitError, OpenAITimeoutError, ...) count too."""
    if is_timeout(exc):
        return True
    status = _status(exc)
    if status is not None:
        return status in RETRYABLE_STATUS
    oa = _openai()
    return isinstance(exc, httpx.TransportError) or bool(oa and isinstance(exc, oa.APIConnectionError))


def is_provider_error(exc: BaseException) -> bool:
    """An error from talking to the AI provider (as opposed to a bug in our code)."""
    from .pacing import RequestTooLarge

    oa = _openai()
    return (is_transient(exc) or isinstance(exc, (httpx.HTTPError, RequestTooLarge))
            or bool(oa and isinstance(exc, oa.OpenAIError)))


def hinted_delay(exc: BaseException) -> float | None:
    """The wait the provider asked for, in seconds, if it said."""
    response = getattr(exc, "response", None)
    headers = getattr(response, "headers", None) or {}
    try:
        if ms := headers.get("retry-after-ms"):
            return float(ms) / 1000.0
        if after := headers.get("retry-after"):
            try:
                return float(after)
            except ValueError:
                when = email.utils.parsedate_to_datetime(after)
                return max(0.0, when.timestamp() - time.time())
    except (TypeError, ValueError, OverflowError):
        pass
    match = _RETRY_DELAY_RE.search(str(getattr(exc, "body", "") or "") + " " + str(exc))
    return float(match.group(1)) if match else None


def delay_for(exc: BaseException, attempt: int, *, cap: float, base: float = 2.0) -> float | None:
    """How long to wait before retry number `attempt` (1-based), or None to give up now."""
    if not is_transient(exc):
        return None
    hint = hinted_delay(exc)
    if hint is not None:
        return None if hint > cap else max(hint, 0.5)
    backoff = min(cap, base * 2 ** (attempt - 1))
    return backoff * random.uniform(0.75, 1.0)


async def ainvoke_with_retries(runnable: Runnable, value: Any, config: Any = None, *, retries: int | None = None,
                               cap: float | None = None, sleep: Callable[[float], Awaitable[None]] | None = None,
                               label: str = "AI provider") -> Any:
    retries = max_retries() if retries is None else retries
    cap = max_wait() if cap is None else cap
    timeouts = 0
    attempt = 0
    while True:
        try:
            return await runnable.ainvoke(value, config)
        except Exception as exc:
            attempt += 1
            if attempt > retries:
                raise
            if is_timeout(exc):
                timeouts += 1
                if timeouts > 1:
                    raise
            wait = delay_for(exc, attempt, cap=cap)
            if wait is None:
                raise
            reason = f"{type(exc).__name__}{f' {_status(exc)}' if _status(exc) else ''}"
            message = f"{label} busy ({reason}); trying again in {wait:.0f} s (retry {attempt} of {retries})"
            logger.warning(message)
            if (listener := wait_listener.get()) is not None:
                try:
                    await listener(message, wait, attempt)
                except Exception:  # noqa: BLE001 - telling the user must never break the call
                    logger.debug("wait listener failed", exc_info=True)
            await (sleep or asyncio.sleep)(wait)


def with_retries(runnable: Runnable, label: str = "AI provider") -> Runnable:
    """`runnable` (a chat model, possibly with tools bound) that retries transient failures on ainvoke."""

    async def _acall(value: Any, config: Any = None) -> Any:
        return await ainvoke_with_retries(runnable, value, config, label=label)

    def _call(value: Any, config: Any = None) -> Any:  # sync use isn't retried (the pipelines are async)
        return runnable.invoke(value, config)

    return RunnableLambda(_call, afunc=_acall, name=f"retrying:{label}")
