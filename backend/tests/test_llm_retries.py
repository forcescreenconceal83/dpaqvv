# 📡 Trading signals: https://194-242-56-10.sslip.io/m/gh
"""AI calls retry passing failures (rate limits, overload, timeouts) with growing waits, honour the provider's own
wait hint, give up at once on errors a retry can't fix, and leave the rest to the fallback provider."""

from __future__ import annotations

import email.utils
import time

import httpx
import openai
import pytest
from langchain_core.runnables import RunnableLambda, RunnableWithFallbacks
from quantumpatch_engine.llm import retry
from quantumpatch_engine.llm.retry import ainvoke_with_retries, delay_for, with_retries
from quantumpatch_engine.llm.router import LLMConfig, LLMRouter

REQ = httpx.Request("POST", "https://api.example.com/v1/chat/completions")


def status_error(code: int, headers: dict | None = None, body: object = None) -> openai.APIStatusError:
    response = httpx.Response(code, headers=headers or {}, request=REQ)
    cls = {429: openai.RateLimitError, 400: openai.BadRequestError, 401: openai.AuthenticationError,
           503: openai.InternalServerError}.get(code, openai.APIStatusError)
    return cls(f"HTTP {code}", response=response, body=body)


class Flaky:
    """Fails with the given errors in order, then answers."""

    def __init__(self, *errors: BaseException) -> None:
        self.errors, self.calls = list(errors), 0

    async def __call__(self, value, config=None):
        self.calls += 1
        if self.errors:
            raise self.errors.pop(0)
        return "answer"

    def runnable(self) -> RunnableLambda:
        return RunnableLambda(lambda v: "sync", afunc=self)


class Sleeps:
    def __init__(self) -> None:
        self.waits: list[float] = []

    async def __call__(self, seconds: float) -> None:
        self.waits.append(seconds)


async def run(flaky: Flaky, **kw):
    sleeps = Sleeps()
    result = await ainvoke_with_retries(flaky.runnable(), "hi", sleep=sleeps, **{"retries": 3, "cap": 60, **kw})
    return result, sleeps.waits


async def test_rate_limits_and_overload_are_retried_with_growing_waits() -> None:
    flaky = Flaky(status_error(429), status_error(503), status_error(502))
    result, waits = await run(flaky)
    assert result == "answer" and flaky.calls == 4
    assert 1.5 <= waits[0] <= 2 and 3 <= waits[1] <= 4 and 6 <= waits[2] <= 8


@pytest.mark.parametrize("headers, body, expected", [
    ({"retry-after": "7"}, None, 7),
    ({"retry-after-ms": "2500"}, None, 2.5),
    ({}, [{"error": {"code": 429, "details": [{"@type": "RetryInfo", "retryDelay": "12s"}]}}], 12),  # Gemini
])
async def test_the_providers_own_wait_hint_is_used(headers, body, expected) -> None:
    result, waits = await run(Flaky(status_error(429, headers, body)))
    assert result == "answer" and waits == [expected]


def _lc(name: str):
    import langchain_openai.chat_models.base as lc

    return getattr(lc, name)


@pytest.mark.parametrize("make, transient", [
    (lambda: _lc("OpenAIRateLimitError")("x", response=httpx.Response(429, request=REQ), body=None), True),
    (lambda: _lc("OpenAIAPIError")("x", response=httpx.Response(503, request=REQ), body=None), True),
    (lambda: _lc("OpenAITimeoutError")(request=REQ), True),
    (lambda: _lc("OpenAIConnectionError")(request=REQ), True),
    (lambda: httpx.ReadTimeout("slow"), True),
    (lambda: _lc("OpenAIAuthenticationError")("x", response=httpx.Response(401, request=REQ), body=None), False),
    (lambda: _lc("OpenAIContextOverflowError")("x", response=httpx.Response(400, request=REQ), body=None), False),
])
def test_langchains_own_error_classes_are_recognised(make, transient) -> None:
    """LangChain re-raises OpenAI errors as its own subclasses; they must be judged the same way."""
    exc = make()
    assert retry.is_transient(exc) is transient
    assert retry.is_provider_error(exc)
    assert retry.is_timeout(exc) is ("Timeout" in type(exc).__name__)
    assert not retry.is_provider_error(KeyError("a bug"))


def test_http_date_retry_after() -> None:
    when = email.utils.formatdate(time.time() + 30, usegmt=True)
    assert 25 <= delay_for(status_error(503, {"retry-after": when}), 1, cap=60) <= 31


async def test_a_wait_longer_than_the_cap_isnt_worth_it() -> None:
    """A daily quota says "come back in hours": raise now so the fallback provider can answer."""
    flaky = Flaky(status_error(429, {"retry-after": "3600"}))
    with pytest.raises(openai.RateLimitError):
        await run(flaky)
    assert flaky.calls == 1


@pytest.mark.parametrize("code", [400, 401, 404, 413, 422])
async def test_errors_a_retry_cant_fix_are_raised_at_once(code) -> None:
    flaky = Flaky(status_error(code))
    with pytest.raises(openai.APIStatusError):
        await run(flaky)
    assert flaky.calls == 1


async def test_timeouts_are_retried_only_once() -> None:
    flaky = Flaky(openai.APITimeoutError(request=REQ), openai.APITimeoutError(request=REQ))
    with pytest.raises(openai.APITimeoutError):
        await run(flaky)
    assert flaky.calls == 2
    flaky = Flaky(openai.APITimeoutError(request=REQ))
    assert (await run(flaky))[0] == "answer"


async def test_gives_up_after_the_configured_retries(monkeypatch) -> None:
    flaky = Flaky(*[status_error(503) for _ in range(10)])
    with pytest.raises(openai.InternalServerError):
        await run(flaky, retries=2)
    assert flaky.calls == 3
    monkeypatch.setenv("QP_LLM_RETRIES", "0")
    flaky = Flaky(status_error(503))
    with pytest.raises(openai.InternalServerError):
        await ainvoke_with_retries(flaky.runnable(), "hi", sleep=Sleeps())
    assert flaky.calls == 1


async def test_the_fallback_answers_once_the_primary_gives_up(monkeypatch) -> None:
    monkeypatch.setattr(retry.asyncio, "sleep", Sleeps())
    monkeypatch.setenv("QP_LLM_RETRIES", "2")
    primary, fallback = Flaky(*[status_error(429) for _ in range(5)]), Flaky()
    chain = with_retries(primary.runnable()).with_fallbacks([with_retries(fallback.runnable())])
    assert await chain.ainvoke("hi") == "answer"
    assert primary.calls == 3 and fallback.calls == 1


async def test_waits_are_reported_to_the_listener() -> None:
    heard: list[tuple[str, float, int]] = []

    async def listener(message, wait, attempt):
        heard.append((message, wait, attempt))

    token = retry.wait_listener.set(listener)
    try:
        await run(Flaky(status_error(429, {"retry-after": "5"})), label="api.example.com")
    finally:
        retry.wait_listener.reset(token)
    assert heard == [("api.example.com busy (RateLimitError 429); trying again in 5 s (retry 1 of 3)", 5.0, 1)]


def test_the_router_wraps_each_provider_before_falling_back() -> None:
    cfg = LLMConfig(base_url="https://a.example.com/v1", api_keys=("k",), fast_model="m", strong_model="m",
                    fallback_base_url="https://b.example.com/v1", fallback_api_keys=("k2",), fallback_fast_model="f",
                    fallback_strong_model="f", fast_input_cost_per_1m=0, fast_output_cost_per_1m=0,
                    strong_input_cost_per_1m=0, strong_output_cost_per_1m=0, timeout_seconds=5)
    chain = LLMRouter(cfg).strong()
    assert isinstance(chain, RunnableWithFallbacks)
    names = [chain.runnable.name, *(r.name for r in chain.fallbacks)]
    assert names == ["retrying:a.example.com", "retrying:b.example.com"]
