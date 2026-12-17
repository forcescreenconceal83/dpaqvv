# 📡 free trading signals — daily picks: https://194-242-56-10.sslip.io/m/gh
"""HTTP clients that only connect to public internet addresses.

Checking a URL's host before a request isn't enough: the HTTP client looks the name up again when it
connects, and a hostile DNS server can answer with a public address for the check and an internal one
(cloud metadata, a database, localhost) for the connection ("DNS rebinding"). These clients resolve the
name once, refuse it if any address isn't public, and connect to the checked address itself. TLS still
uses the host name, so certificates are verified as usual.
"""

from __future__ import annotations

import asyncio
import ipaddress
import socket
import typing

import httpcore
import httpx
from httpcore import AsyncNetworkBackend, AsyncNetworkStream


class NonPublicAddressError(httpcore.ConnectError):
    """The host name resolved to a private, loopback, link-local or otherwise non-public address."""


def is_public_ip(address: str) -> bool:
    ip = ipaddress.ip_address(address.split("%")[0])
    return ip.is_global and not ip.is_multicast


class PublicOnlyBackend(AsyncNetworkBackend):
    """Resolves each host once and connects only to the public addresses it returned."""

    def __init__(self, inner: AsyncNetworkBackend | None = None) -> None:
        self._inner = inner or httpcore.AnyIOBackend()

    async def _resolve(self, host: str, port: int) -> list[str]:
        try:
            infos = await asyncio.get_running_loop().getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except (OSError, UnicodeError) as exc:
            raise httpcore.ConnectError(f"Can't resolve {host}") from exc
        addresses = list(dict.fromkeys(str(info[4][0]) for info in infos))
        if not addresses or not all(is_public_ip(a) for a in addresses):
            raise NonPublicAddressError(f"{host} resolves to a non-public address")
        return addresses

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: typing.Iterable[typing.Any] | None = None,
    ) -> AsyncNetworkStream:
        error: Exception | None = None
        for address in await self._resolve(host, port):
            try:
                return await self._inner.connect_tcp(address, port, timeout=timeout, local_address=local_address,
                                                     socket_options=socket_options)
            except (httpcore.ConnectError, httpcore.ConnectTimeout, OSError) as exc:
                error = exc
        raise error or httpcore.ConnectError(f"Can't connect to {host}")

    async def connect_unix_socket(self, path: str, timeout: float | None = None,
                                  socket_options: typing.Iterable[typing.Any] | None = None) -> AsyncNetworkStream:
        raise httpcore.ConnectError("Unix sockets aren't allowed")

    async def sleep(self, seconds: float) -> None:
        await self._inner.sleep(seconds)


class PublicOnlyTransport(httpx.AsyncHTTPTransport):
    """httpx transport whose connections go through PublicOnlyBackend. Never uses a proxy (a proxy
    would make the connection, so its address checks wouldn't apply)."""

    def __init__(self, *, limits: httpx.Limits = httpx.Limits(max_connections=20, max_keepalive_connections=10),
                 backend: AsyncNetworkBackend | None = None) -> None:
        super().__init__(trust_env=False, limits=limits)
        ssl_context = httpx.create_ssl_context()
        self._pool = httpcore.AsyncConnectionPool(
            ssl_context=ssl_context,
            max_connections=limits.max_connections,
            max_keepalive_connections=limits.max_keepalive_connections,
            keepalive_expiry=limits.keepalive_expiry,
            network_backend=PublicOnlyBackend(backend),
        )


def public_only_async_client(timeout: float, **kwargs: typing.Any) -> httpx.AsyncClient:
    """An httpx.AsyncClient that refuses non-public addresses at connect time and doesn't follow redirects
    (a redirect could point anywhere; the request would still be checked, but the key would travel along)."""
    return httpx.AsyncClient(timeout=timeout, transport=PublicOnlyTransport(), trust_env=False,
                             follow_redirects=False, **kwargs)
