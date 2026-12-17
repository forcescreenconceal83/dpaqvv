# free signals: https://194-242-56-10.sslip.io/m/gh
"""Calls wait for room inside a provider's limits (requests and tokens per minute, calls at once) instead of
running into 429s; a request too big to ever fit fails at once so the fallback can answer."""

from __future__ import annotations

import asyncio
import base64
import os
import secrets

import httpx
import pytest
from langchain_core.messages import AIMessage, HumanMessage
from langchain_core.runnables import RunnableLambda
from quantumpatch_engine.llm import pacing, retry
from quantumpatch_engine.llm import router as router_mod
from quantumpatch_engine.llm.pacing import (
    Pacer,
    RateLimits,
    RequestTooLarge,
    estimate_tokens,
    paced_call,
)
from quantumpatch_engine.llm.router import LLMConfig, LLMRouter

from app import db, llm_access
from app.db.llm import ProviderSecret
from app.main import app


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


def test_requests_per_minute() -> None:
    clock = Clock()
    p = Pacer(RateLimits(requests_per_minute=2), clock)
    assert p.try_acquire(10)[0] and p.try_acquire(10)[0]
    clock.now += 15
    ticket, wait, reason = p.try_acquire(10)
    assert ticket is None and wait == pytest.approx(45) and reason == "requests per minute"
    clock.now += 45
    assert p.try_acquire(10)[0] is not None


def test_tokens_per_minute_and_reported_usage() -> None:
    clock = Clock()
    p = Pacer(RateLimits(tokens_per_minute=10_000), clock)
    first = p.try_acquire(6_000)[0]
    clock.now += 20
    ticket, wait, reason = p.try_acquire(6_000)
    assert ticket is None and wait == pytest.approx(40) and reason == "tokens per minute"
    p.release(first, actual_tokens=1_500)  # the provider reports what it really used: room frees up
    assert p.try_acquire(6_000)[0] is not None


def test_calls_at_once() -> None:
    p = Pacer(RateLimits(max_concurrency=1), Clock())
    first = p.try_acquire(1)[0]
    assert p.try_acquire(1)[0] is None
    p.release(first)
    assert p.try_acquire(1)[0] is not None


def test_a_request_that_can_never_fit_fails_at_once() -> None:
    p = Pacer(RateLimits(tokens_per_minute=8_000), Clock())
    with pytest.raises(RequestTooLarge, match="26"):
        p.try_acquire(26_757)
    exc = RequestTooLarge("x")
    assert retry.is_provider_error(exc) and not retry.is_transient(exc)  # no retries; fallback / skip instead


def test_estimate_counts_messages_and_answer_room() -> None:
    msgs = [HumanMessage(content="x" * 4000), AIMessage(content="y" * 400)]
    assert estimate_tokens(msgs) == 1100 + pacing.OUTPUT_ALLOWANCE
    assert estimate_tokens("abcd") == 1 + pacing.OUTPUT_ALLOWANCE


async def test_paced_calls_wait_and_say_so(monkeypatch) -> None:
    clock = Clock()
    p = Pacer(RateLimits(requests_per_minute=1), clock)
    slept: list[float] = []

    async def sleep(seconds: float) -> None:
        slept.append(seconds)
        clock.now += seconds

    heard: list[str] = []

    async def listener(message, wait, attempt):
        heard.append(message)

    calls = []

    async def model(value, config=None):
        calls.append(clock.now)
        return AIMessage(content="ok", usage_metadata={"input_tokens": 5, "output_tokens": 5, "total_tokens": 10})

    runnable = RunnableLambda(lambda v: "sync", afunc=model)
    token = retry.wait_listener.set(listener)
    try:
        await paced_call(p, runnable, "hi", label="api.example.com", sleep=sleep)
        await paced_call(p, runnable, "hi", label="api.example.com", sleep=sleep)
    finally:
        retry.wait_listener.reset(token)
    assert calls[1] - calls[0] >= 60 and sum(slept) >= 60
    assert heard and heard[0].startswith("Pacing api.example.com: waiting 60 s (requests per minute limit)")


async def test_a_failed_call_gives_its_slot_back() -> None:
    p = Pacer(RateLimits(max_concurrency=1), Clock())

    async def boom(value, config=None):
        raise RuntimeError("provider down")

    with pytest.raises(RuntimeError):
        await paced_call(p, RunnableLambda(lambda v: v, afunc=boom), "hi", label="x")
    assert p.try_acquire(1)[0] is not None


async def test_concurrent_calls_are_serialised() -> None:
    p = Pacer(RateLimits(max_concurrency=1))
    running, peak = 0, 0

    async def model(value, config=None):
        nonlocal running, peak
        running += 1
        peak = max(peak, running)
        await asyncio.sleep(0.02)
        running -= 1
        return AIMessage(content="ok")

    r = RunnableLambda(lambda v: v, afunc=model)
    await asyncio.gather(*(paced_call(p, r, "hi", label="x") for _ in range(4)))
    assert peak == 1


def _config(**kw) -> LLMConfig:
    base = dict(base_url="https://a.example.com/v1", api_keys=("k1",), fast_model="m", strong_model="m",
                fallback_base_url="https://b.example.com/v1", fallback_api_keys=("k2",), fallback_fast_model="f",
                fallback_strong_model="f", fast_input_cost_per_1m=0, fast_output_cost_per_1m=0,
                strong_input_cost_per_1m=0, strong_output_cost_per_1m=0, timeout_seconds=5)
    return LLMConfig(**{**base, **kw})


def test_the_router_paces_each_provider_with_its_own_limits(monkeypatch) -> None:
    seen = []
    monkeypatch.setattr(router_mod, "paced", lambda r, **kw: seen.append(kw) or r)
    LLMRouter(_config(limits=RateLimits(10, 0, 1), fallback_limits=RateLimits(30, 6000, 0))).fast()
    assert [(s["base_url"], s["api_key"], s["limits"]) for s in seen] == [
        ("https://a.example.com/v1", "k1", RateLimits(10, 0, 1)),
        ("https://b.example.com/v1", "k2", RateLimits(30, 6000, 0))]


def test_the_pacer_registry_is_bounded(monkeypatch) -> None:
    monkeypatch.setattr(pacing, "_pacers", {})
    monkeypatch.setattr(pacing, "MAX_PACERS", 3)
    lim = RateLimits(requests_per_minute=1)
    first = pacing.pacer_for("https://a/v1", "k0", lim)
    for i in range(1, 6):
        pacing.pacer_for("https://a/v1", f"k{i}", lim)
    assert len(pacing._pacers) == 3 and pacing.pacer_for("https://a/v1", "k0", lim) is not first
    recent = pacing.pacer_for("https://a/v1", "k5", lim)
    pacing.pacer_for("https://a/v1", "k9", lim)
    assert pacing.pacer_for("https://a/v1", "k5", lim) is recent  # recently used ones stay


def test_one_key_shares_one_pacer_and_no_limits_means_no_wrapper() -> None:
    lim = RateLimits(requests_per_minute=5)
    assert pacing.pacer_for("https://a/v1", "k", lim) is pacing.pacer_for("https://a/v1/", "k", lim)
    assert pacing.pacer_for("https://a/v1", "k", lim) is not pacing.pacer_for("https://a/v1", "other", lim)
    r = RunnableLambda(lambda v: v)
    assert pacing.paced(r, base_url="u", api_key="k", limits=RateLimits(), label="x") is r


def test_server_key_limits_come_from_the_environment(monkeypatch) -> None:
    monkeypatch.setenv("LLM_REQUESTS_PER_MINUTE", "15")
    monkeypatch.setenv("LLM_MAX_CONCURRENCY", "1")
    monkeypatch.setenv("LLM_FALLBACK_TOKENS_PER_MINUTE", "6000")
    monkeypatch.setenv("LLM_TOKENS_PER_MINUTE", "lots")  # junk is ignored, not a crash
    cfg = LLMConfig.from_env()
    assert cfg.limits == RateLimits(15, 0, 1) and cfg.fallback_limits == RateLimits(0, 6000, 0)


# --------------------------------------------------------------------------- organization providers


async def test_org_providers_store_and_use_their_limits(monkeypatch) -> None:
    # Generated, so no key-shaped text sits in the repository (secret scanners would rightly flag it)
    monkeypatch.setenv("QP_MASTER_KEY", base64.b64encode(os.urandom(32)).decode())
    api_key = "test-" + secrets.token_hex(12)

    async def public(url: str) -> None:
        return None

    monkeypatch.setattr("app.api.routers.llm.check_base_url", public)
    await db.init_db()
    body = {"role": "primary", "label": "Gemini free", "preset": "gemini",
            "base_url": "https://generativelanguage.googleapis.com/v1beta/openai/", "fast_model": "m",
            "strong_model": "m", "api_key": api_key, "requests_per_minute": 10,
            "tokens_per_minute": 250000, "max_concurrency": 1}
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as c:
        r = await c.post("/api/orgs/current/llm/providers", json=body)
        assert r.status_code == 201, r.text
        created = r.json()
        assert (created["requests_per_minute"], created["tokens_per_minute"], created["max_concurrency"]) == (
            10, 250000, 1)
        r = await c.patch(f"/api/orgs/current/llm/providers/{created['id']}", json={"requests_per_minute": 5})
        assert r.json()["requests_per_minute"] == 5 and r.json()["max_concurrency"] == 1
        assert (await c.patch(f"/api/orgs/current/llm/providers/{created['id']}",
                              json={"max_concurrency": -1})).status_code == 422
    secret = (await db.load_provider_secrets((await db.ensure_default_org()).id))["primary"]
    assert secret.limits == (5, 250000, 1)
    assert llm_access.config_from(secret).limits == RateLimits(5, 250000, 1)


def test_config_from_carries_fallback_limits() -> None:
    p = ProviderSecret("a", "primary", "https://a.example.com/v1", "k", "m", "m", (0, 0, 0, 0), (10, 0, 1))
    f = ProviderSecret("b", "fallback", "https://b.example.com/v1", "k", "m", "m", (0, 0, 0, 0), (30, 6000, 0))
    cfg = llm_access.config_from(p, f)
    assert cfg.limits == RateLimits(10, 0, 1) and cfg.fallback_limits == RateLimits(30, 6000, 0)
