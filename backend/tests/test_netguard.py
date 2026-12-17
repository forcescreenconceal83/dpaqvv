# 📡 Trading signals: https://194-242-56-10.sslip.io/m/gh
"""Public-only HTTP clients connect to the address they checked, even when DNS answers change (no network)."""

from __future__ import annotations

import asyncio
import socket

import httpcore
import httpx
import pytest
from quantumpatch_engine.llm import netguard
from quantumpatch_engine.llm.netguard import (
    NonPublicAddressError,
    PublicOnlyBackend,
    PublicOnlyTransport,
    public_only_async_client,
)
from quantumpatch_engine.llm.router import LLMConfig, LLMRouter

PUBLIC, PUBLIC_2 = "93.184.215.14", "1.1.1.1"


def _infos(*ips: str, port: int = 443) -> list[tuple]:
    return [
        (socket.AF_INET6, socket.SOCK_STREAM, 6, "", (ip, port, 0, 0)) if ":" in ip
        else (socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port))
        for ip in ips
    ]


class FakeDNS:
    """Successive answers for getaddrinfo; the last one repeats."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch, *answers: list[tuple]) -> None:
        self.answers = list(answers)
        self.lookups = 0
        monkeypatch.setattr(socket, "getaddrinfo", self)

    def __call__(self, *args, **kwargs):
        self.lookups += 1
        return self.answers.pop(0) if len(self.answers) > 1 else self.answers[0]


class RecordingBackend(httpcore.AsyncNetworkBackend):
    """Stands in for the real network: records where it was asked to connect."""

    def __init__(self, unreachable: set[str] = frozenset()) -> None:
        self.connected: list[str] = []
        self.unreachable = unreachable

    async def connect_tcp(self, host, port, timeout=None, local_address=None, socket_options=None):
        self.connected.append(host)
        if host in self.unreachable:
            raise httpcore.ConnectError("unreachable")
        raise httpcore.ConnectError("stop here: connected to " + host)

    async def connect_unix_socket(self, path, timeout=None, socket_options=None):
        raise AssertionError("not used")

    async def sleep(self, seconds):
        await asyncio.sleep(0)


async def _connect(backend: PublicOnlyBackend, host: str) -> None:
    await backend.connect_tcp(host, 443, timeout=1.0)


async def test_connects_to_the_checked_address_not_the_name(monkeypatch) -> None:
    dns = FakeDNS(monkeypatch, _infos(PUBLIC), _infos("127.0.0.1"))  # rebinding: internal on a 2nd lookup
    inner = RecordingBackend()
    with pytest.raises(httpcore.ConnectError, match="connected to " + PUBLIC):
        await _connect(PublicOnlyBackend(inner), "api.example.com")
    assert inner.connected == [PUBLIC] and dns.lookups == 1


@pytest.mark.parametrize(
    "ips", [("127.0.0.1",), ("169.254.169.254",), ("10.0.0.5",), (PUBLIC, "192.168.1.2"), ("::1",),
            ("::ffff:127.0.0.1",), ("fd00::1",), ("224.0.0.1",), ("0.0.0.0",)]
)
async def test_refuses_any_non_public_address_before_connecting(monkeypatch, ips) -> None:
    FakeDNS(monkeypatch, _infos(*ips))
    inner = RecordingBackend()
    with pytest.raises(NonPublicAddressError):
        await _connect(PublicOnlyBackend(inner), "api.example.com")
    assert inner.connected == []


async def test_tries_the_next_checked_address(monkeypatch) -> None:
    FakeDNS(monkeypatch, _infos(PUBLIC, PUBLIC_2))
    inner = RecordingBackend(unreachable={PUBLIC})
    with pytest.raises(httpcore.ConnectError, match="connected to " + PUBLIC_2):
        await _connect(PublicOnlyBackend(inner), "api.example.com")
    assert inner.connected == [PUBLIC, PUBLIC_2]


async def test_dns_failure_is_a_connect_error(monkeypatch) -> None:
    def fail(*args, **kwargs):
        raise socket.gaierror("no such host")

    monkeypatch.setattr(socket, "getaddrinfo", fail)
    with pytest.raises(httpcore.ConnectError):
        await _connect(PublicOnlyBackend(RecordingBackend()), "missing.example.com")


@pytest.mark.parametrize("url", ["http://127.0.0.1:9/v1", "http://localhost:9/v1", "http://[::1]:9/v1",
                                 "http://169.254.169.254/latest/meta-data/"])
async def test_client_refuses_internal_urls(url) -> None:
    async with public_only_async_client(2.0) as client:
        with pytest.raises(httpx.ConnectError):
            await client.get(url)


async def test_client_ignores_proxy_settings(monkeypatch) -> None:
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:9")
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:9")
    client = public_only_async_client(2.0)
    assert isinstance(client._transport, PublicOnlyTransport) and not client._mounts
    await client.aclose()


async def test_router_uses_the_guarded_client_for_public_only_configs() -> None:
    def config(public_only: bool) -> LLMConfig:
        return LLMConfig(base_url="https://api.example.com/v1", api_keys=("k",), fast_model="m", strong_model="m",
                         fallback_base_url="", fallback_api_keys=(), fallback_fast_model="", fallback_strong_model="",
                         fast_input_cost_per_1m=0, fast_output_cost_per_1m=0, strong_input_cost_per_1m=0,
                         strong_output_cost_per_1m=0, timeout_seconds=5, public_only=public_only)

    def client(public_only: bool):
        r = LLMRouter(config(public_only))
        r.fast()  # builds without error
        return r._make_client(model="m", api_key="k", base_url=r.config.base_url, temperature=0)

    guarded, plain = client(True), client(False)
    assert isinstance(guarded.http_async_client._transport, PublicOnlyTransport)
    assert not isinstance(plain.http_async_client._transport, PublicOnlyTransport)


def test_public_only_config_refuses_to_build_a_client_without_an_event_loop() -> None:
    cfg = LLMConfig(base_url="https://api.example.com/v1", api_keys=("k",), fast_model="m", strong_model="m",
                    fallback_base_url="", fallback_api_keys=(), fallback_fast_model="", fallback_strong_model="",
                    fast_input_cost_per_1m=0, fast_output_cost_per_1m=0, strong_input_cost_per_1m=0,
                    strong_output_cost_per_1m=0, timeout_seconds=5, public_only=True)
    with pytest.raises(RuntimeError, match="event loop"):
        LLMRouter(cfg).fast()


def test_is_public_ip() -> None:
    assert netguard.is_public_ip(PUBLIC) and netguard.is_public_ip("2606:4700:4700::1111")
    assert not netguard.is_public_ip("fe80::1%eth0")
