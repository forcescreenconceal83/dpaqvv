"""Which AI provider an organization's work uses, within which budget (bring your own key).

Order: the organization's own provider (Settings → AI providers), else the server's key from the
environment (LLM_* variables, the "platform" key) unless QP_PLATFORM_LLM=off. An organization that set up
its own provider never falls back to the platform key, even when its own is broken: it may have chosen
its own provider precisely so its code doesn't go anywhere else.

Budget: Organization.monthly_llm_budget_usd caps this calendar month's AI spend (llm_usage). For the
organization's own key, 0 means no cap. The platform key is always capped by the plan's budget too. When
the budget runs out, work continues without AI (local heuristics and codemods): nothing is refused.

Base URLs must be https and resolve to public addresses, so nobody can point the server at an internal
service (cloud metadata, databases). The address is checked again at every connection
(quantumpatch_engine.llm.netguard), because DNS can answer differently after the first check.
Self-hosted setups with a local model server (Ollama, vLLM) can allow
private and http URLs with QP_ALLOW_PRIVATE_LLM_URLS=true.
"""

from __future__ import annotations

import asyncio
import ipaddress
import os
import socket
import time
from dataclasses import dataclass, field
from urllib.parse import urlsplit

import httpx
from quantumpatch_engine.llm import CostTelemetry, LLMRouter
from quantumpatch_engine.llm.netguard import public_only_async_client
from quantumpatch_engine.llm.pacing import RateLimits
from quantumpatch_engine.llm.router import LLMConfig

from app import db
from app.db.llm import ProviderSecret
from app.quotas import get_plan_limits
from app.security import secretbox

# OpenAI-compatible endpoints. Models aren't preset: names change too often; the form asks for them.
PRESETS: dict[str, dict[str, str]] = {
    "openai": {"label": "OpenAI", "base_url": "https://api.openai.com/v1"},
    "anthropic": {"label": "Anthropic", "base_url": "https://api.anthropic.com/v1/"},
    "gemini": {"label": "Google Gemini", "base_url": "https://generativelanguage.googleapis.com/v1beta/openai/"},
    "groq": {"label": "Groq", "base_url": "https://api.groq.com/openai/v1"},
    "openrouter": {"label": "OpenRouter", "base_url": "https://openrouter.ai/api/v1"},
    "mistral": {"label": "Mistral", "base_url": "https://api.mistral.ai/v1"},
    "ollama": {"label": "Ollama (self-hosted)", "base_url": "http://localhost:11434/v1"},
    "custom": {"label": "Other OpenAI-compatible endpoint", "base_url": ""},
}
TEST_TIMEOUT_S = 20.0


def _flag(name: str, default: bool) -> bool:
    raw = os.getenv(name, "").strip().lower()
    return default if not raw else raw in {"1", "true", "yes", "on"}


def private_urls_allowed() -> bool:
    return _flag("QP_ALLOW_PRIVATE_LLM_URLS", False)


def platform_llm_enabled() -> bool:
    return _flag("QP_PLATFORM_LLM", True)


# ----------------------------------------------------------------------------- base URL safety

def _resolve(host: str, port: int) -> list[str]:
    return sorted({info[4][0] for info in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)})


async def check_base_url(url: str) -> str | None:
    """An error message, or None when the server may send requests (and the key) to `url`."""
    try:
        parts = urlsplit(url.strip())
        port = parts.port
    except ValueError:
        return "Base URL isn't a valid URL."
    allow_private = private_urls_allowed()
    if parts.scheme not in {"https", "http"} or not parts.hostname:
        return "Base URL must start with https://."
    if parts.username or parts.password:
        return "Base URL must not contain a user name or password; put the key in the API key field."
    if parts.query or parts.fragment:
        return "Base URL must not have a query string or fragment."
    if parts.scheme == "http" and not allow_private:
        return ("Base URL must use https. A self-hosted model server over http needs the server setting "
                "QP_ALLOW_PRIVATE_LLM_URLS=true.")
    try:
        addrs = await asyncio.to_thread(_resolve, parts.hostname, port or (443 if parts.scheme == "https" else 80))
    except (OSError, UnicodeError):
        return f"Can't resolve {parts.hostname}."
    if not allow_private:
        for a in addrs:
            ip = ipaddress.ip_address(a.split("%")[0])
            if not ip.is_global or ip.is_multicast:
                where = (f"{parts.hostname} is a private or reserved address" if a == parts.hostname
                         else f"{parts.hostname} resolves to a private or reserved address ({a})")
                return f"{where}. A self-hosted model server needs the server setting QP_ALLOW_PRIVATE_LLM_URLS=true."
    return None


# ----------------------------------------------------------------------------- per-organization access

def _timeout() -> float:
    try:
        return float(os.getenv("LLM_TIMEOUT_SECONDS", "18"))
    except ValueError:
        return 18.0


def config_from(primary: ProviderSecret, fallback: ProviderSecret | None = None) -> LLMConfig:
    fb = fallback
    return LLMConfig(
        base_url=primary.base_url,
        api_keys=(primary.api_key or "no-key",),  # keyless local servers still get a placeholder header
        fast_model=primary.fast_model,
        strong_model=primary.strong_model,
        fallback_base_url=fb.base_url if fb else "",
        fallback_api_keys=((fb.api_key or "no-key"),) if fb else (),
        fallback_fast_model=fb.fast_model if fb else "",
        fallback_strong_model=fb.strong_model if fb else "",
        fast_input_cost_per_1m=primary.costs[0],
        fast_output_cost_per_1m=primary.costs[1],
        strong_input_cost_per_1m=primary.costs[2],
        strong_output_cost_per_1m=primary.costs[3],
        timeout_seconds=_timeout(),
        # Re-checked at every connection, not just here: DNS can answer differently later.
        public_only=not private_urls_allowed(),
        limits=RateLimits(*primary.limits),
        fallback_limits=RateLimits(*fb.limits) if fb else RateLimits(),
    )


def _disabled() -> LLMRouter:
    """A router with no key: is_configured is False, so callers use local heuristics."""
    return LLMRouter(LLMConfig(
        base_url="", api_keys=(), fast_model="", strong_model="", fallback_base_url="", fallback_api_keys=(),
        fallback_fast_model="", fallback_strong_model="", fast_input_cost_per_1m=0.0, fast_output_cost_per_1m=0.0,
        strong_input_cost_per_1m=0.0, strong_output_cost_per_1m=0.0, timeout_seconds=_timeout()))


@dataclass
class OrgLLM:
    """The AI an organization's work may use right now. `router.is_configured` is False when it may not."""

    router: LLMRouter
    source: str                     # "org" | "platform" | "none"
    reason: str                     # why the AI isn't available (source "none"), or ""
    org_id: str | None = None
    budget_usd: float | None = None  # the cap that applies; None = no cap
    spent_usd: float = 0.0          # this month, before this run
    _recorded: dict[int, float] = field(default_factory=dict)

    @property
    def is_configured(self) -> bool:
        return self.router.is_configured

    @property
    def model_label(self) -> str:
        if not self.is_configured:
            return f"local heuristics ({self.reason})" if self.reason else "local heuristics"
        who = "your organization's provider" if self.source == "org" else "the server's provider"
        return f"{self.router.config.fast_model} via {who}"

    def over_budget(self, run_cost_usd: float = 0.0) -> bool:
        """True once this month's spend plus this run's reaches the cap: stop starting AI calls."""
        return self.budget_usd is not None and self.spent_usd + run_cost_usd >= self.budget_usd

    def _pending(self, telemetry: CostTelemetry) -> float:
        """What `telemetry` spent that isn't in spent_usd yet (record() moves it there)."""
        return max(0.0, telemetry.total_cost_usd - self._recorded.get(id(telemetry), 0.0))

    def usable(self, telemetry: CostTelemetry | None = None) -> bool:
        return self.is_configured and not self.over_budget(self._pending(telemetry) if telemetry else 0.0)

    async def record(self, telemetry: CostTelemetry, purpose: str, scan_id: str | None = None) -> None:
        """Add what `telemetry` spent since the last record to the organization's usage."""
        if not self.org_id or self.source == "none":
            return
        key = id(telemetry)
        new = round(telemetry.total_cost_usd - self._recorded.get(key, 0.0), 6)
        if new <= 0:
            return
        self._recorded[key] = telemetry.total_cost_usd
        self.spent_usd = round(self.spent_usd + new, 6)
        await db.record_llm_usage(self.org_id, new, source=self.source, purpose=purpose, scan_id=scan_id)


def _none(reason: str, org_id: str | None = None) -> OrgLLM:
    return OrgLLM(router=_disabled(), source="none", reason=reason, org_id=org_id)


async def llm_for_org(org_id: str | None) -> OrgLLM:
    org_id = org_id or db.DEFAULT_ORG_ID
    org = await db.get_org(org_id)
    org_budget = float((org or {}).get("monthly_llm_budget_usd") or 0.0)
    spent = await db.month_llm_spend(org_id)

    try:
        providers = await db.load_provider_secrets(org_id)
    except secretbox.SecretBoxError:
        return _none("your organization's AI key can't be decrypted: the server's QP_MASTER_KEY changed", org_id)
    primary = providers.get("primary")
    if primary is not None:
        for p in (primary, providers.get("fallback")):
            if p is not None and (err := await check_base_url(p.base_url)):
                return _none(f"AI provider URL not allowed: {err}", org_id)
        cap = org_budget if org_budget > 0 else None
        llm = OrgLLM(router=LLMRouter(config_from(primary, providers.get("fallback"))), source="org", reason="",
                     org_id=org_id, budget_usd=cap, spent_usd=spent)
    else:
        if not platform_llm_enabled():
            return _none("no AI provider configured", org_id)
        router = LLMRouter()
        if not router.is_configured:
            return _none("no AI provider configured", org_id)
        plan_cap = float(get_plan_limits(str((org or {}).get("plan") or "free"))["monthly_llm_budget_usd"])
        cap = min(plan_cap, org_budget) if org_budget > 0 else plan_cap
        llm = OrgLLM(router=router, source="platform", reason="", org_id=org_id, budget_usd=cap, spent_usd=spent)
    if llm.over_budget():
        return _none(f"this month's AI budget (${llm.budget_usd:.2f}) is used up", org_id)
    return llm


async def llm_for_scan(scan_id: str) -> OrgLLM:
    meta = await db.get_scan_tenant_meta(scan_id)
    return await llm_for_org(meta["org_id"] if meta else None)


# ----------------------------------------------------------------------------- test connection

def _redact(text: str, secret: str) -> str:
    return text.replace(secret, "***") if secret and len(secret) >= 4 else text


def _test_client() -> httpx.AsyncClient:
    if private_urls_allowed():
        return httpx.AsyncClient(timeout=TEST_TIMEOUT_S, follow_redirects=False)
    return public_only_async_client(TEST_TIMEOUT_S)


async def test_provider(p: ProviderSecret) -> tuple[bool, str]:
    """Send a one-word request to the fast and the strong model. (ok, message for the user)."""
    if err := await check_base_url(p.base_url):
        return False, err
    url = p.base_url.rstrip("/") + "/chat/completions"
    headers = {"Authorization": f"Bearer {p.api_key or 'no-key'}", "Content-Type": "application/json"}
    results = []
    async with _test_client() as client:
        for tier, model in (("fast", p.fast_model), ("strong", p.strong_model)):
            if tier == "strong" and model == p.fast_model:
                continue
            t0 = time.perf_counter()
            try:
                resp = await client.post(url, headers=headers, json={
                    "model": model, "max_tokens": 5, "messages": [{"role": "user", "content": "Reply with OK."}]})
            except httpx.HTTPError as exc:
                return False, _redact(f"{tier} model {model}: can't reach {p.base_url} ({type(exc).__name__})", p.api_key)
            ms = int((time.perf_counter() - t0) * 1000)
            if resp.status_code != 200:
                detail = resp.text[:200].replace("\n", " ")
                return False, _redact(f"{tier} model {model}: HTTP {resp.status_code} {detail}", p.api_key)
            try:
                resp.json()["choices"][0]
            except (ValueError, KeyError, IndexError, TypeError):
                return False, f"{tier} model {model}: the reply isn't an OpenAI-style chat completion"
            results.append(f"{tier} {model} {ms} ms")
    return True, "OK: " + ", ".join(results)
