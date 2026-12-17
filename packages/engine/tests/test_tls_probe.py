# 📡 Trading signals: https://194-242-56-10.sslip.io/m/gh
"""The TLS probe only connects to addresses it has checked, even when DNS answers change (no network)."""

from __future__ import annotations

import socket

import pytest
from quantumpatch_engine import TLSProbeError, probe_tls_sync, tls

PUBLIC, PUBLIC_2, PUBLIC_V6 = "93.184.215.14", "1.1.1.1", "2606:4700:4700::1111"


def _infos(*ips: str, port: int = 443) -> list[tuple]:
    return [
        (socket.AF_INET6, socket.SOCK_STREAM, 6, "", (ip, port, 0, 0)) if ":" in ip
        else (socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port))
        for ip in ips
    ]


class FakeNet:
    """Replaces DNS and sockets. `answers` are the successive DNS replies; the last one repeats."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch, *answers: list[tuple]) -> None:
        self.answers = list(answers)
        self.lookups = 0
        self.connected: list[tuple] = []
        self.closed = 0
        self.unreachable: set[str] = set()
        net = self

        class FakeSocket:
            def __init__(self, *args, **kwargs) -> None:
                pass

            def settimeout(self, timeout) -> None:
                assert timeout and timeout > 0

            def connect(self, sockaddr) -> None:
                net.connected.append(sockaddr)
                if sockaddr[0] in net.unreachable:
                    raise OSError("unreachable")

            def close(self) -> None:
                net.closed += 1

            def sendall(self, data) -> None:
                pass

            def recv(self, n) -> bytes:
                return b""

            def __enter__(self):
                return self

            def __exit__(self, *exc) -> None:
                self.close()

        def getaddrinfo(*args, **kwargs):
            net.lookups += 1
            return net.answers.pop(0) if len(net.answers) > 1 else net.answers[0]

        def create_connection(address, *args, **kwargs):
            # Like the real one: resolves the host name again.
            sock = FakeSocket()
            sock.connect(getaddrinfo(*address)[0][4])
            return sock

        monkeypatch.setattr(tls.socket, "getaddrinfo", getaddrinfo)
        monkeypatch.setattr(tls.socket, "socket", FakeSocket)
        monkeypatch.setattr(tls.socket, "create_connection", create_connection)


class FakeContext:
    """Stands in for ssl.SSLContext: records the SNI name, then fails so that the fallback runs too."""

    names: list[str] = []

    def wrap_socket(self, sock, server_hostname=None):
        self.names.append(server_hostname)
        raise tls.ssl.SSLError("handshake failed")


@pytest.fixture
def sni(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    FakeContext.names = []
    monkeypatch.setattr(tls.ssl, "create_default_context", FakeContext)
    monkeypatch.setattr(tls, "_permissive_context", FakeContext)
    return FakeContext.names


@pytest.mark.parametrize("internal", ["127.0.0.1", "169.254.169.254", "10.0.0.5"])
def test_dns_rebinding_never_reaches_an_internal_address(monkeypatch, sni, internal) -> None:
    net = FakeNet(monkeypatch, _infos(PUBLIC), _infos(internal))
    with pytest.raises(TLSProbeError):
        probe_tls_sync("rebind.example.com")
    # Two classic handshakes (strict, permissive), the PQC probe and three legacy versions.
    assert net.connected == [(PUBLIC, 443)] * 6
    assert net.lookups == 1
    assert sni == ["rebind.example.com"] * 2  # the certificate is still requested by name


@pytest.mark.parametrize(
    "ips", [("127.0.0.1",), (PUBLIC, "10.0.0.5"), ("::1",), ("::ffff:127.0.0.1",), ("224.0.0.1",)]
)
def test_any_non_public_address_is_refused_before_connecting(monkeypatch, ips) -> None:
    net = FakeNet(monkeypatch, _infos(*ips))
    with pytest.raises(TLSProbeError) as exc:
        probe_tls_sync("mixed.example.com")
    assert exc.value.code == "FORBIDDEN_TARGET"
    assert net.connected == []


def test_connect_falls_back_to_the_next_checked_address(monkeypatch) -> None:
    net = FakeNet(monkeypatch, _infos(PUBLIC))
    net.unreachable = {PUBLIC_V6}
    tls._connect(_infos(PUBLIC_V6, PUBLIC_2), 1.0)
    assert [a[0] for a in net.connected] == [PUBLIC_V6, PUBLIC_2]
    assert net.closed == 1  # only the failed socket
    assert net.lookups == 0


def test_connect_reports_the_error_when_nothing_answers(monkeypatch) -> None:
    net = FakeNet(monkeypatch, _infos(PUBLIC))
    net.unreachable = {PUBLIC, PUBLIC_2}
    with pytest.raises(OSError, match="unreachable"):
        tls._connect(_infos(PUBLIC, PUBLIC_2), 1.0)
    assert net.closed == 2


def test_dns_failure(monkeypatch) -> None:
    def fail(*args, **kwargs):
        raise socket.gaierror("no such host")

    monkeypatch.setattr(tls.socket, "getaddrinfo", fail)
    with pytest.raises(TLSProbeError) as exc:
        probe_tls_sync("missing.example.com")
    assert exc.value.code == "DNS_ERROR"
