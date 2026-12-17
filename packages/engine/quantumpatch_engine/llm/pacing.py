# free signals: https://194-242-56-10.sslip.io/m/gh
"""Stay inside an AI provider's limits instead of running into them.

Free and cheap tiers allow only so many requests and tokens per minute (and sometimes one request at a time).
Sending faster just earns "429 too many requests". With limits set for a provider, each call waits for room first:

    requests per minute   calls started in the last 60 seconds
    tokens per minute     tokens sent and received in the last 60 seconds (estimated before the call, corrected
                          from the provider's reported usage after it)
    at once               calls running at the same time

A call that could never fit (its estimated tokens alone exceed the per-minute limit) fails at once with
RequestTooLarge, so a fallback provider can answer instead of every retry failing the same way.

Limits are per provider endpoint and key, shared by everything in this process (several scans of one
organization share them). Separate worker processes each count on their own, so with N workers set roughly 1/N.
"""

from __future__ import annotations

import asyncio
import threading
import time
from collections import deque
from dataclasses import dataclass
from typing import Any, Callable

from langchain_core.runnables import Runnable, RunnableLambda

WINDOW_S = 60.0
OUTPUT_ALLOWANCE = 1024  # tokens assumed for the answer until the provider reports the real number


class RequestTooLarge(Exception):
    """The request alone needs more tokens than the provider allows per minute: no wait makes it fit."""


@dataclass(frozen=True)
class RateLimits:
    requests_per_minute: int = 0  # 0 = no limit
    tokens_per_minute: int = 0
    max_concurrency: int = 0

    @property
    def active(self) -> bool:
        return bool(self.requests_per_minute or self.tokens_per_minute or self.max_concurrency)


class Pacer:
    """Sliding-window limits for one provider key. Safe across threads and event loops."""

    def __init__(self, limits: RateLimits, clock: Callable[[], float] = time.monotonic) -> None:
        self.limits = limits
        self._clock = clock
        self._lock = threading.Lock()
        self._requests: deque[float] = deque()
        self._tokens: deque[list[float]] = deque()  # [started_at, tokens]; tokens corrected after the call
        self._running = 0

    def _trim(self, now: float) -> None:
        while self._requests and self._requests[0] <= now - WINDOW_S:
            self._requests.popleft()
        while self._tokens and self._tokens[0][0] <= now - WINDOW_S:
            self._tokens.popleft()

    def try_acquire(self, tokens: int) -> tuple[list[float] | None, float, str]:
        """(ticket, 0, "") when the call may start now, else (None, seconds to wait, which limit)."""
        lim = self.limits
        if lim.tokens_per_minute and tokens > lim.tokens_per_minute:
            raise RequestTooLarge(f"this request needs about {tokens} tokens, more than the provider's "
                                  f"{lim.tokens_per_minute} tokens per minute")
        with self._lock:
            now = self._clock()
            self._trim(now)
            if lim.max_concurrency and self._running >= lim.max_concurrency:
                return None, 0.5, "calls at once"
            if lim.requests_per_minute and len(self._requests) >= lim.requests_per_minute:
                return None, self._requests[0] + WINDOW_S - now, "requests per minute"
            if lim.tokens_per_minute:
                used = sum(t for _, t in self._tokens)
                if used + tokens > lim.tokens_per_minute:
                    # wait until enough of the oldest calls leave the window
                    need, freed = used + tokens - lim.tokens_per_minute, 0.0
                    for started, t in self._tokens:
                        freed += t
                        if freed >= need:
                            return None, started + WINDOW_S - now, "tokens per minute"
            self._requests.append(now)
            ticket = [now, float(tokens)]
            self._tokens.append(ticket)
            self._running += 1
            return ticket, 0.0, ""

    def release(self, ticket: list[float], actual_tokens: int | None = None) -> None:
        with self._lock:
            self._running = max(0, self._running - 1)
            if actual_tokens is not None and actual_tokens >= 0:
                ticket[1] = float(actual_tokens)


# Keyed by the key itself: it is already in memory (the router's config holds it), and a hash of it would
# only be a label. Never logged or shown. Bounded, so keys of deleted providers don't pile up.
_pacers: dict[tuple[str, str, RateLimits], Pacer] = {}
_pacers_lock = threading.Lock()
MAX_PACERS = 512


def pacer_for(base_url: str, api_key: str, limits: RateLimits) -> Pacer:
    key = (base_url.rstrip("/"), api_key, limits)
    with _pacers_lock:
        pacer = _pacers.pop(key, None) or Pacer(limits)
        _pacers[key] = pacer  # most recently used last
        while len(_pacers) > MAX_PACERS:
            del _pacers[next(iter(_pacers))]
        return pacer


def estimate_tokens(value: Any) -> int:
    """Rough token count of a chat request (about 4 characters per token) plus room for the answer."""
    if isinstance(value, str):
        text = value
    elif isinstance(value, (list, tuple)):
        text = "".join(str(getattr(m, "content", m)) for m in value)
    else:
        text = str(getattr(value, "content", value))
    return len(text) // 4 + OUTPUT_ALLOWANCE


def reported_tokens(response: Any) -> int | None:
    usage = getattr(response, "usage_metadata", None) or {}
    total = usage.get("total_tokens") if isinstance(usage, dict) else None
    return int(total) if isinstance(total, (int, float)) else None


async def paced_call(pacer: Pacer, runnable: Runnable, value: Any, config: Any = None, *, label: str,
                     sleep: Callable[[float], Any] | None = None) -> Any:
    from .retry import wait_listener  # retry imports nothing from here

    tokens = estimate_tokens(value)
    told = 0.0
    while True:
        ticket, wait, reason = pacer.try_acquire(tokens)
        if ticket is not None:
            break
        wait = max(wait, 0.05)
        if wait >= 2 and (listener := wait_listener.get()) is not None and time.monotonic() - told > 10:
            told = time.monotonic()
            try:
                await listener(f"Pacing {label}: waiting {wait:.0f} s ({reason} limit)", wait, 0)
            except Exception:  # noqa: BLE001 - telling the user must never break the call
                pass
        await (sleep or asyncio.sleep)(min(wait, 5.0))
    try:
        response = await runnable.ainvoke(value, config)
    except BaseException:
        pacer.release(ticket)
        raise
    pacer.release(ticket, reported_tokens(response))
    return response


def paced(runnable: Runnable, *, base_url: str, api_key: str, limits: RateLimits, label: str) -> Runnable:
    """`runnable` that waits for room within `limits` before each async call (no-op without limits)."""
    if not limits.active:
        return runnable
    pacer = pacer_for(base_url, api_key, limits)

    async def _acall(value: Any, config: Any = None) -> Any:
        return await paced_call(pacer, runnable, value, config, label=label)

    def _call(value: Any, config: Any = None) -> Any:  # sync use isn't paced (the pipelines are async)
        return runnable.invoke(value, config)

    return RunnableLambda(_call, afunc=_acall, name=f"paced:{label}")
