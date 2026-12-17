# 📡 free trading signals — daily picks: https://194-242-56-10.sslip.io/m/gh
"""Generic .env OpenAI-Compatible router with multi-key rotation & provider fallback."""

from __future__ import annotations

import asyncio
import itertools
import os
import threading
import weakref
from dataclasses import dataclass
from typing import Any

import httpx
from dotenv import load_dotenv
from langchain_openai import ChatOpenAI

from .netguard import public_only_async_client
from .pacing import RateLimits, paced
from .retry import with_retries

load_dotenv()

_key_lock = threading.Lock()
_key_cycle_cache: dict[tuple[str, ...], itertools.cycle] = {}
_loop_clients: "weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, dict[bool, httpx.AsyncClient]]" = (
    weakref.WeakKeyDictionary()
)


def _get_shared_async_client(timeout_seconds: float, public_only: bool = False) -> httpx.AsyncClient | None:
    """Return a warm keep-alive httpx.AsyncClient bound to the current event loop.

    public_only: connect only to public addresses, checked at connect time (see netguard). Used for
    provider URLs that users typed, so they can't point the server at internal services.
    """
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        return None
    clients = _loop_clients.setdefault(loop, {})
    client = clients.get(public_only)
    if client is None or client.is_closed:
        if public_only:
            client = public_only_async_client(timeout_seconds)
        else:
            client = httpx.AsyncClient(
                timeout=timeout_seconds,
                limits=httpx.Limits(max_connections=20, max_keepalive_connections=10),
            )
        clients[public_only] = client
    return client


def _next_key(keys: tuple[str, ...]) -> str:
    if not keys:
        return ""
    if len(keys) == 1:
        return keys[0]
    with _key_lock:
        cyc = _key_cycle_cache.get(keys)
        if cyc is None:
            cyc = itertools.cycle(keys)
            _key_cycle_cache[keys] = cyc
        return next(cyc)


def _parse_keys(raw_multi: str, raw_single: str) -> tuple[str, ...]:
    items = [k.strip() for k in raw_multi.split(",") if k.strip() and not k.strip().startswith("PASTE_")]
    if not items and raw_single.strip() and not raw_single.strip().startswith(("your_", "PASTE_")):
        items = [raw_single.strip()]
    return tuple(items)


@dataclass(frozen=True)
class LLMConfig:
    """Runtime LLM configuration loaded from environment variables."""

    base_url: str
    api_keys: tuple[str, ...]
    fast_model: str
    strong_model: str
    fallback_base_url: str
    fallback_api_keys: tuple[str, ...]
    fallback_fast_model: str
    fallback_strong_model: str
    fast_input_cost_per_1m: float
    fast_output_cost_per_1m: float
    strong_input_cost_per_1m: float
    strong_output_cost_per_1m: float
    timeout_seconds: float
    # Connect only to public addresses (user-supplied provider URLs). Without an async event loop there
    # is no shared client to enforce it, so such configs must be used from async code.
    public_only: bool = False
    # Provider limits to stay inside (free tiers): requests/tokens per minute, calls at once. 0 = none.
    limits: RateLimits = RateLimits()
    fallback_limits: RateLimits = RateLimits()

    @property
    def api_key(self) -> str:
        return _next_key(self.api_keys)

    @classmethod
    def from_env(cls) -> "LLMConfig":
        load_dotenv(override=False)
        single = (
            os.getenv("LLM_API_KEY")
            or os.getenv("GEMINI_API_KEY")
            or os.getenv("DEEPSEEK_API_KEY")
            or os.getenv("XAI_API_KEY")
            or os.getenv("OPENAI_API_KEY")
            or ""
        )
        primary_keys = _parse_keys(os.getenv("LLM_API_KEYS", ""), single)
        fallback_keys = _parse_keys(
            os.getenv("LLM_FALLBACK_API_KEYS", ""),
            os.getenv("LLM_FALLBACK_API_KEY", ""),
        )
        return cls(
            base_url=os.getenv(
                "LLM_BASE_URL",
                "https://generativelanguage.googleapis.com/v1beta/openai/",
            ).strip(),
            api_keys=primary_keys,
            fast_model=os.getenv("LLM_FAST_MODEL", "gemini-3.5-flash-lite").strip(),
            strong_model=os.getenv("LLM_STRONG_MODEL", "gemini-3.6-flash").strip(),
            fallback_base_url=os.getenv("LLM_FALLBACK_BASE_URL", "").strip(),
            fallback_api_keys=fallback_keys,
            fallback_fast_model=os.getenv("LLM_FALLBACK_FAST_MODEL", "").strip(),
            fallback_strong_model=os.getenv("LLM_FALLBACK_STRONG_MODEL", "").strip(),
            fast_input_cost_per_1m=float(os.getenv("LLM_FAST_INPUT_COST_PER_1M", "0.10")),
            fast_output_cost_per_1m=float(os.getenv("LLM_FAST_OUTPUT_COST_PER_1M", "0.40")),
            strong_input_cost_per_1m=float(os.getenv("LLM_STRONG_INPUT_COST_PER_1M", "1.25")),
            strong_output_cost_per_1m=float(os.getenv("LLM_STRONG_OUTPUT_COST_PER_1M", "5.00")),
            timeout_seconds=float(os.getenv("LLM_TIMEOUT_SECONDS", "18")),
            limits=_limits_from_env("LLM_"),
            fallback_limits=_limits_from_env("LLM_FALLBACK_"),
        )

    @property
    def is_configured(self) -> bool:
        return bool(self.api_keys or (self.fallback_base_url and self.fallback_api_keys))

    @property
    def has_fallback(self) -> bool:
        return bool(self.fallback_base_url and self.fallback_api_keys and (self.fallback_fast_model or self.fallback_strong_model))


class LLMRouter:
    """Provides fast (analyst triage) and strong (remediator patch) chat clients."""

    def __init__(self, config: LLMConfig | None = None) -> None:
        self.config = config or LLMConfig.from_env()

    @property
    def is_configured(self) -> bool:
        return self.config.is_configured

    def _make_client(self, model: str, api_key: str, base_url: str, temperature: float) -> ChatOpenAI:
        shared_http = _get_shared_async_client(self.config.timeout_seconds, self.config.public_only)
        if shared_http is None and self.config.public_only:
            raise RuntimeError("A public-only LLM config needs a running event loop (use the async API).")
        kwargs: dict[str, Any] = {
            "model": model,
            "api_key": api_key or "missing-key",
            "base_url": base_url,
            "temperature": temperature,
            "timeout": self.config.timeout_seconds,
            "max_retries": 0,
        }
        if shared_http is not None:
            kwargs["http_async_client"] = shared_http
        return ChatOpenAI(**kwargs)

    def _build_with_rotations(self, tier: str, temperature: float, tools: list[dict[str, Any]] | None = None) -> Any:
        model = self.config.strong_model if tier == "strong" else self.config.fast_model
        primary_key = _next_key(self.config.api_keys)
        clients = [
            self._make_client(model=model, api_key=primary_key, base_url=self.config.base_url, temperature=temperature)
        ]
        if self.config.has_fallback:
            fb_model = (
                (self.config.fallback_strong_model or self.config.fallback_fast_model)
                if tier == "strong"
                else (self.config.fallback_fast_model or self.config.fallback_strong_model)
            )
            fb_key = _next_key(self.config.fallback_api_keys)
            clients.append(
                self._make_client(
                    model=fb_model,
                    api_key=fb_key,
                    base_url=self.config.fallback_base_url,
                    temperature=temperature,
                )
            )

        if tools:
            clients = [c.bind_tools(tools) for c in clients]
        # Each provider paces itself to its limits and retries passing failures (rate limits, overload,
        # timeouts) on its own first; only when it gives up does the fallback provider take over.
        endpoints = [(self.config.base_url, primary_key, self.config.limits)]
        if len(clients) > 1:
            endpoints.append((self.config.fallback_base_url, fb_key, self.config.fallback_limits))
        clients = [with_retries(paced(c, base_url=url, api_key=key, limits=lim, label=_host(url)), label=_host(url))
                   for c, (url, key, lim) in zip(clients, endpoints)]

        primary = clients[0]
        if len(clients) > 1:
            return primary.with_fallbacks(clients[1:])
        return primary

    def fast(self, temperature: float = 0.0, tools: list[dict[str, Any]] | None = None) -> Any:
        return self._build_with_rotations(tier="fast", temperature=temperature, tools=tools)

    def strong(self, temperature: float = 0.0, tools: list[dict[str, Any]] | None = None) -> Any:
        return self._build_with_rotations(tier="strong", temperature=temperature, tools=tools)

    def estimate_cost_usd(
        self,
        tier: str,
        prompt_tokens: int,
        completion_tokens: int,
    ) -> float:
        if tier == "strong":
            in_rate = self.config.strong_input_cost_per_1m
            out_rate = self.config.strong_output_cost_per_1m
        else:
            in_rate = self.config.fast_input_cost_per_1m
            out_rate = self.config.fast_output_cost_per_1m
        cost = (prompt_tokens / 1_000_000.0) * in_rate + (completion_tokens / 1_000_000.0) * out_rate
        return round(cost, 6)


def _limits_from_env(prefix: str) -> RateLimits:
    def num(name: str) -> int:
        try:
            return max(0, int(os.getenv(prefix + name, "0") or 0))
        except ValueError:
            return 0

    return RateLimits(num("REQUESTS_PER_MINUTE"), num("TOKENS_PER_MINUTE"), num("MAX_CONCURRENCY"))


def _host(url: str) -> str:
    from urllib.parse import urlsplit

    return urlsplit(url).hostname or "AI provider"


def get_fast_llm(temperature: float = 0.0) -> Any:
    return LLMRouter().fast(temperature=temperature)


def get_strong_llm(temperature: float = 0.0) -> Any:
    return LLMRouter().strong(temperature=temperature)
