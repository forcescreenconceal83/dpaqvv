# 📡 free trading signals — daily picks: https://194-242-56-10.sslip.io/m/gh
"""Tests for quantumpatch-mcp stdio default, streamable HTTP transport, and API-key auth."""

from __future__ import annotations

import asyncio
import contextlib
import json
import socket
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import httpx2
import pytest
import uvicorn
from mcp.client.session import ClientSession
from mcp.client.streamable_http import streamable_http_client

from quantumpatch_mcp.http_auth import (
    APIKeyPrincipal,
    AuthFailure,
    BackendAPIKeyVerifier,
    SlidingWindowRateLimiter,
    extract_api_key_from_headers,
    is_origin_allowed,
    redact_api_keys,
    validate_http_config,
)
from quantumpatch_mcp.server import build_streamable_http_app, main, mcp, parse_args


@contextlib.asynccontextmanager
async def _run_uvicorn_app(app: Any):
    """Run an ASGI app on an ephemeral 127.0.0.1 port for real TCP Streamable HTTP tests."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    sock.listen(128)
    port = sock.getsockname()[1]

    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error")
    server = uvicorn.Server(config)
    task = asyncio.create_task(server.serve(sockets=[sock]))
    try:
        while not server.started:
            await asyncio.sleep(0.02)
        yield f"http://127.0.0.1:{port}"
    finally:
        server.should_exit = True
        await task
        sock.close()


class _FakeKeyBackend:
    """In-memory key store matching backend GET /api/orgs/current behavior (valid, revoked, expired)."""

    def __init__(self) -> None:
        self.keys: dict[str, dict[str, Any]] = {}
        self.calls: list[str] = []

    def add_key(
        self,
        raw_key: str,
        *,
        org_id: str = "org_1",
        role: str = "developer",
        key_id: str = "key_1",
        revoked: bool = False,
        expires_at: datetime | None = None,
    ) -> None:
        self.keys[raw_key] = {
            "org_id": org_id,
            "role": role,
            "key_id": key_id,
            "revoked": revoked,
            "expires_at": expires_at,
        }

    def revoke(self, raw_key: str) -> None:
        self.keys[raw_key]["revoked"] = True

    def make_transport(self) -> httpx2.MockTransport:
        def _handler(request: httpx2.Request) -> httpx2.Response:
            assert request.url.path == "/api/orgs/current"
            raw_key = request.headers.get("x-api-key", "")
            self.calls.append(raw_key)
            record = self.keys.get(raw_key)
            if not record or record["revoked"]:
                return httpx2.Response(
                    401,
                    json={"detail": "Invalid, expired or revoked API key", "code": "INVALID_API_KEY"},
                )
            exp = record["expires_at"]
            if exp is not None and exp <= datetime.now(timezone.utc):
                return httpx2.Response(
                    401,
                    json={"detail": "Invalid, expired or revoked API key", "code": "INVALID_API_KEY"},
                )
            return httpx2.Response(
                200,
                json={
                    "organization": {"id": record["org_id"], "plan": "pro"},
                    "actor": {
                        "role": record["role"],
                        "auth_method": "api_key",
                        "actor_id": record["key_id"],
                    },
                },
            )

        return httpx2.MockTransport(_handler)


# ---------------------------------------------------------------------------
# CLI & configuration guardrails
# ---------------------------------------------------------------------------


def test_stdio_remains_default_transport(monkeypatch) -> None:
    called: list[str] = []
    monkeypatch.setattr(mcp, "run", lambda transport="stdio": called.append(transport))

    args = parse_args([])
    assert args.transport == "stdio"

    main([])
    assert called == ["stdio"]


def test_http_mode_requires_backend_url_unless_local_dev_flag(monkeypatch, capsys) -> None:
    monkeypatch.delenv("QP_BACKEND_URL", raising=False)
    with pytest.raises(SystemExit) as exc_info:
        main(["--transport", "streamable-http"])
    assert exc_info.value.code == 2
    assert "--backend-url" in capsys.readouterr().err


@pytest.mark.parametrize("bad_host", ["0.0.0.0", "192.168.1.5", "mcp.example.com", "::"])
def test_unauthenticated_local_flag_refuses_non_loopback_hosts(bad_host: str) -> None:
    with pytest.raises(ValueError, match="loopback"):
        validate_http_config(host=bad_host, backend_url="", allow_unauthenticated_local=True)


@pytest.mark.parametrize("loopback_host", ["127.0.0.1", "localhost", "::1"])
def test_unauthenticated_local_flag_allows_loopback_hosts(loopback_host: str) -> None:
    assert validate_http_config(host=loopback_host, backend_url="", allow_unauthenticated_local=True) == ""


@pytest.mark.parametrize("bad_url", ["not-a-url", "ftp://example.com", "http://"])
def test_invalid_backend_url_rejected(bad_url: str) -> None:
    with pytest.raises(ValueError, match="Invalid --backend-url"):
        validate_http_config(host="127.0.0.1", backend_url=bad_url, allow_unauthenticated_local=False)


# ---------------------------------------------------------------------------
# Header extraction & BackendAPIKeyVerifier unit tests
# ---------------------------------------------------------------------------


def test_extract_api_key_supports_x_api_key_and_bearer() -> None:
    assert extract_api_key_from_headers([(b"X-API-Key", b"qp_abc123")]) == "qp_abc123"
    assert extract_api_key_from_headers([(b"Authorization", b"Bearer qp_xyz789")]) == "qp_xyz789"

    with pytest.raises(AuthFailure) as missing:
        extract_api_key_from_headers([])
    assert missing.value.status_code == 401 and missing.value.code == "MISSING_API_KEY"

    for bad_headers in (
        [(b"X-API-Key", b"not_a_qp_key")],
        [(b"Authorization", b"Bearer jwt_token_here")],
        [(b"Authorization", b"Basic dXNlcjpwYXNz")],
    ):
        with pytest.raises(AuthFailure) as bad:
            extract_api_key_from_headers(bad_headers)
        assert bad.value.status_code == 401 and bad.value.code == "INVALID_API_KEY"


async def test_backend_verifier_valid_revoked_expired_and_invalid() -> None:
    backend = _FakeKeyBackend()
    backend.add_key("qp_valid_key", org_id="org_42", role="admin", key_id="key_42")
    backend.add_key("qp_revoked_key", revoked=True)
    backend.add_key("qp_expired_key", expires_at=datetime.now(timezone.utc) - timedelta(minutes=5))

    client = httpx2.AsyncClient(transport=backend.make_transport())
    verifier = BackendAPIKeyVerifier("http://backend.local:8000", client=client)
    try:
        # Valid key succeeds
        principal = await verifier.verify("qp_valid_key")
        assert principal == APIKeyPrincipal(org_id="org_42", role="admin", actor_id="key_42")

        # Invalid / unknown, revoked, and expired keys all fail closed with 401
        for bad_key in ("qp_unknown_key", "qp_revoked_key", "qp_expired_key"):
            with pytest.raises(AuthFailure) as exc_info:
                await verifier.verify(bad_key)
            assert exc_info.value.status_code == 401
            assert exc_info.value.code == "INVALID_API_KEY"

        # Revoking a previously valid key takes effect immediately (no stale cache)
        backend.revoke("qp_valid_key")
        with pytest.raises(AuthFailure) as revoked_after:
            await verifier.verify("qp_valid_key")
        assert revoked_after.value.status_code == 401
    finally:
        await client.aclose()


async def test_backend_verifier_rejects_dev_mode_and_handles_outage() -> None:
    # Defence in depth: reject backend responses that did not authenticate via api_key (e.g. QP_DEV_MODE=true)
    dev_client = httpx2.AsyncClient(
        transport=httpx2.MockTransport(
            lambda _req: httpx2.Response(
                200,
                json={
                    "organization": {"id": "org_default"},
                    "actor": {"role": "admin", "auth_method": "dev", "actor_id": "anonymous"},
                },
            )
        )
    )
    verifier = BackendAPIKeyVerifier("http://backend.local:8000", client=dev_client)
    try:
        with pytest.raises(AuthFailure) as exc_info:
            await verifier.verify("qp_any_key")
        assert exc_info.value.status_code == 401
        assert exc_info.value.code == "INVALID_API_KEY"
    finally:
        await dev_client.aclose()

    # Backend connection failure fails closed with 503
    def _boom(request: httpx2.Request) -> httpx2.Response:
        raise httpx2.ConnectError("connection refused", request=request)

    down_client = httpx2.AsyncClient(transport=httpx2.MockTransport(_boom))
    down_verifier = BackendAPIKeyVerifier("http://backend.local:8000", client=down_client)
    try:
        with pytest.raises(AuthFailure) as exc_info:
            await down_verifier.verify("qp_valid_key")
        assert exc_info.value.status_code == 503
        assert exc_info.value.code == "AUTH_BACKEND_UNAVAILABLE"
    finally:
        await down_client.aclose()


# ---------------------------------------------------------------------------
# End-to-end Streamable HTTP MCP transport tests
# ---------------------------------------------------------------------------


async def test_streamable_http_auth_enforcement_and_mcp_tool_roundtrip(tmp_path: Path) -> None:
    sample = tmp_path / "weak.py"
    sample.write_text("import hashlib\nh = hashlib.md5(b'secret').hexdigest()\n", encoding="utf-8")

    backend = _FakeKeyBackend()
    backend.add_key("qp_live_key", org_id="org_team", role="developer", key_id="key_team")
    backend.add_key("qp_revoked_key", revoked=True)
    backend.add_key("qp_expired_key", expires_at=datetime.now(timezone.utc) - timedelta(seconds=30))

    mock_client = httpx2.AsyncClient(transport=backend.make_transport())
    verifier = BackendAPIKeyVerifier("http://backend.local:8000", client=mock_client)
    app = build_streamable_http_app(
        host="127.0.0.1",
        streamable_http_path="/mcp",
        stateless_http=True,
        verifier=verifier,
    )

    try:
        async with _run_uvicorn_app(app) as base_url:
            async with httpx2.AsyncClient() as http:
                # 1. /healthz works without auth
                health = await http.get(f"{base_url}/healthz")
                assert health.status_code == 200
                assert health.json()["status"] == "ok"

                # 2. Missing key -> 401 MISSING_API_KEY
                r_missing = await http.post(f"{base_url}/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "initialize"})
                assert r_missing.status_code == 401
                assert r_missing.json()["code"] == "MISSING_API_KEY"
                assert "www-authenticate" in r_missing.headers

                # 3. Malformed, unknown, revoked, and expired keys -> 401 INVALID_API_KEY
                for bad_key in ("bad_prefix", "qp_unknown", "qp_revoked_key", "qp_expired_key"):
                    r_bad = await http.post(
                        f"{base_url}/mcp",
                        headers={"X-API-Key": bad_key},
                        json={"jsonrpc": "2.0", "id": 1, "method": "initialize"},
                    )
                    assert r_bad.status_code == 401
                    assert r_bad.json()["code"] == "INVALID_API_KEY"

            # 4. Valid X-API-Key connects via real MCP Streamable HTTP client & runs scan_file
            async with httpx2.AsyncClient(headers={"X-API-Key": "qp_live_key"}) as authed_http:
                async with streamable_http_client(f"{base_url}/mcp", http_client=authed_http) as (
                    read_stream,
                    write_stream,
                ):
                    async with ClientSession(read_stream, write_stream) as session:
                        await session.initialize()
                        tools = await session.list_tools()
                        assert "scan_file" in {t.name for t in tools.tools}

                        res = await session.call_tool(
                            "scan_file",
                            {"workspace_path": str(tmp_path), "file_path": "weak.py"},
                        )
                        assert not res.is_error
                        parsed = json.loads(res.content[0].text)
                        assert parsed["findings_count"] == 1
                        assert parsed["findings"][0]["algorithm"] == "MD5"

            # 5. Valid Authorization: Bearer qp_... also works
            async with httpx2.AsyncClient(headers={"Authorization": "Bearer qp_live_key"}) as bearer_http:
                async with streamable_http_client(f"{base_url}/mcp", http_client=bearer_http) as (
                    read_stream,
                    write_stream,
                ):
                    async with ClientSession(read_stream, write_stream) as session:
                        await session.initialize()
                        tools = await session.list_tools()
                        assert "scan_workspace" in {t.name for t in tools.tools}

            # 6. Once revoked, the same key is rejected immediately
            backend.revoke("qp_live_key")
            async with httpx2.AsyncClient() as http:
                r_revoked = await http.post(
                    f"{base_url}/mcp",
                    headers={"X-API-Key": "qp_live_key"},
                    json={"jsonrpc": "2.0", "id": 2, "method": "initialize"},
                )
                assert r_revoked.status_code == 401
                assert r_revoked.json()["code"] == "INVALID_API_KEY"
    finally:
        await mock_client.aclose()


async def test_streamable_http_unauthenticated_local_dev_mode() -> None:
    app = build_streamable_http_app(
        host="127.0.0.1",
        streamable_http_path="/mcp",
        allow_unauthenticated_local=True,
        stateless_http=False,
    )
    async with _run_uvicorn_app(app) as base_url:
        async with streamable_http_client(f"{base_url}/mcp") as (read_stream, write_stream):
            async with ClientSession(read_stream, write_stream) as session:
                await session.initialize()
                tools = await session.list_tools()
                assert "probe_tls_endpoint" in {t.name for t in tools.tools}


# ---------------------------------------------------------------------------
# Security Audit Part 3: Origin validation, body size cap, rate limiting, no-key-logging
# ---------------------------------------------------------------------------


def test_is_origin_allowed_strict_parsing() -> None:
    allowed = ("http://localhost:*", "https://app.example.com")
    assert is_origin_allowed("http://localhost:3000", allowed)
    assert is_origin_allowed("http://localhost:8001", allowed)
    assert is_origin_allowed("https://app.example.com", allowed)
    assert is_origin_allowed("https://app.example.com:443", allowed)

    for bad in (
        "null",
        "",
        "https://evil.example",
        "http://localhost.evil.example:3000",
        "http://localhost:3000@evil.example",
        "https://app.example.com/path",
        "https://app.example.com?x=1",
        "http://app.example.com",
        "javascript:alert(1)",
    ):
        assert not is_origin_allowed(bad, allowed), f"Origin should be rejected: {bad!r}"


async def test_origin_header_enforced_in_authenticated_and_local_modes() -> None:
    # 1. Local dev mode still blocks cross-origin browser requests (DNS rebinding defence)
    local_app = build_streamable_http_app(
        host="127.0.0.1",
        streamable_http_path="/mcp",
        allow_unauthenticated_local=True,
        stateless_http=True,
    )
    async with _run_uvicorn_app(local_app) as base_url:
        async with httpx2.AsyncClient() as http:
            for bad_origin in ("https://evil.example", "null", "http://localhost.evil.example:8001"):
                resp = await http.post(
                    f"{base_url}/mcp",
                    headers={"Origin": bad_origin},
                    json={"jsonrpc": "2.0", "id": 1, "method": "initialize"},
                )
                assert resp.status_code == 403
                assert resp.json()["code"] == "ORIGIN_NOT_ALLOWED"

            # Loopback origin is allowed by default
            ok_health = await http.get(f"{base_url}/healthz", headers={"Origin": "http://localhost:3000"})
            assert ok_health.status_code == 200

    # 2. Custom --allowed-origins allows configured origin and rejects unconfigured origins
    backend = _FakeKeyBackend()
    backend.add_key("qp_origin_key")
    mock_client = httpx2.AsyncClient(transport=backend.make_transport())
    verifier = BackendAPIKeyVerifier("http://backend.local:8000", client=mock_client)
    app = build_streamable_http_app(
        host="127.0.0.1",
        streamable_http_path="/mcp",
        stateless_http=True,
        allowed_origins=["https://trusted.example.com"],
        verifier=verifier,
    )
    try:
        async with _run_uvicorn_app(app) as base_url:
            async with httpx2.AsyncClient() as http:
                r_denied = await http.get(f"{base_url}/healthz", headers={"Origin": "http://localhost:3000"})
                assert r_denied.status_code == 403
                assert r_denied.json()["code"] == "ORIGIN_NOT_ALLOWED"

                r_allowed = await http.get(f"{base_url}/healthz", headers={"Origin": "https://trusted.example.com"})
                assert r_allowed.status_code == 200
    finally:
        await mock_client.aclose()


async def test_request_body_size_limit_content_length_and_chunked() -> None:
    backend = _FakeKeyBackend()
    backend.add_key("qp_body_key")
    mock_client = httpx2.AsyncClient(transport=backend.make_transport())
    verifier = BackendAPIKeyVerifier("http://backend.local:8000", client=mock_client)
    app = build_streamable_http_app(
        host="127.0.0.1",
        streamable_http_path="/mcp",
        stateless_http=True,
        max_body_bytes=256,
        verifier=verifier,
    )
    try:
        async with _run_uvicorn_app(app) as base_url:
            async with httpx2.AsyncClient() as http:
                # 1. Oversized body with Content-Length -> 413 PAYLOAD_TOO_LARGE
                big_payload = b'{"jsonrpc":"2.0","id":1,"data":"' + (b"A" * 512) + b'"}'
                r_cl = await http.post(
                    f"{base_url}/mcp",
                    headers={"X-API-Key": "qp_body_key", "Content-Type": "application/json"},
                    content=big_payload,
                )
                assert r_cl.status_code == 413
                assert r_cl.json()["code"] == "PAYLOAD_TOO_LARGE"

                # 2. Oversized chunked streaming body (no Content-Length) -> 413 PAYLOAD_TOO_LARGE
                async def _chunked_body():
                    yield b'{"jsonrpc":"2.0","id":1,"data":"'
                    for _ in range(10):
                        yield b"B" * 64
                    yield b'"}'

                r_chunked = await http.post(
                    f"{base_url}/mcp",
                    headers={"X-API-Key": "qp_body_key", "Content-Type": "application/json"},
                    content=_chunked_body(),
                )
                assert r_chunked.status_code == 413
                assert r_chunked.json()["code"] == "PAYLOAD_TOO_LARGE"
    finally:
        await mock_client.aclose()


async def test_per_api_key_rate_limiting_returns_429_and_retry_after() -> None:
    now = [1000.0]

    def _clock() -> float:
        return now[0]

    backend = _FakeKeyBackend()
    backend.add_key("qp_rate_key_a", key_id="key_a")
    backend.add_key("qp_rate_key_b", key_id="key_b")
    mock_client = httpx2.AsyncClient(transport=backend.make_transport())
    verifier = BackendAPIKeyVerifier("http://backend.local:8000", client=mock_client)
    app = build_streamable_http_app(
        host="127.0.0.1",
        streamable_http_path="/mcp",
        stateless_http=True,
        rate_limit_rpm=2,
        rate_limit_clock=_clock,
        verifier=verifier,
    )
    try:
        async with _run_uvicorn_app(app) as base_url:
            async with httpx2.AsyncClient() as http:
                payload = {"jsonrpc": "2.0", "id": 1, "method": "initialize"}
                # First 2 requests for key A are not rate-limited (status != 429)
                for _ in range(2):
                    r = await http.post(f"{base_url}/mcp", headers={"X-API-Key": "qp_rate_key_a"}, json=payload)
                    assert r.status_code != 429

                # 3rd request within same 60s window hits 429 + Retry-After
                r3 = await http.post(f"{base_url}/mcp", headers={"X-API-Key": "qp_rate_key_a"}, json=payload)
                assert r3.status_code == 429
                assert r3.json()["code"] == "RATE_LIMITED"
                assert int(r3.headers["retry-after"]) >= 1

                # Key B has its own independent bucket and is NOT blocked
                rb = await http.post(f"{base_url}/mcp", headers={"X-API-Key": "qp_rate_key_b"}, json=payload)
                assert rb.status_code != 429

                # Advancing clock beyond 60s window restores quota for key A
                now[0] += 61.0
                r_after = await http.post(f"{base_url}/mcp", headers={"X-API-Key": "qp_rate_key_a"}, json=payload)
                assert r_after.status_code != 429
    finally:
        await mock_client.aclose()


async def test_api_keys_are_never_logged_or_leaked_in_errors(caplog) -> None:
    secret_key = "qp_super_secret_sentinel_987654321"
    caplog.set_level("DEBUG")

    assert secret_key not in redact_api_keys(f"header X-API-Key={secret_key} failed")
    assert "qp_[REDACTED]" in redact_api_keys(f"header X-API-Key={secret_key} failed")

    # 1. Backend network error must not attach raw key or httpx2 Request via __cause__
    def _boom(request: httpx2.Request) -> httpx2.Response:
        raise httpx2.ConnectError(f"refused for {request.url}", request=request)

    down_client = httpx2.AsyncClient(transport=httpx2.MockTransport(_boom))
    down_verifier = BackendAPIKeyVerifier("http://backend.local:8000", client=down_client)
    try:
        with pytest.raises(AuthFailure) as exc_info:
            await down_verifier.verify(secret_key)
        assert exc_info.value.__cause__ is None
        assert secret_key not in str(exc_info.value)
        assert secret_key not in exc_info.value.detail
    finally:
        await down_client.aclose()

    # 2. HTTP middleware failure paths (401, 403, 413, 429) must never echo or log the secret key
    backend = _FakeKeyBackend()
    backend.add_key(secret_key, revoked=True)
    mock_client = httpx2.AsyncClient(transport=backend.make_transport())
    verifier = BackendAPIKeyVerifier("http://backend.local:8000", client=mock_client)
    app = build_streamable_http_app(
        host="127.0.0.1",
        streamable_http_path="/mcp",
        stateless_http=True,
        max_body_bytes=128,
        verifier=verifier,
    )
    try:
        async with _run_uvicorn_app(app) as base_url:
            async with httpx2.AsyncClient() as http:
                responses = [
                    await http.post(f"{base_url}/mcp", headers={"X-API-Key": secret_key}, json={"a": 1}),
                    await http.post(
                        f"{base_url}/mcp",
                        headers={"Authorization": f"Bearer {secret_key}", "Origin": "https://evil.example"},
                        json={"a": 1},
                    ),
                    await http.post(
                        f"{base_url}/mcp",
                        headers={"X-API-Key": secret_key},
                        content=b"X" * 256,
                    ),
                ]
                for resp in responses:
                    assert secret_key not in resp.text
                    for k, v in resp.headers.items():
                        assert secret_key not in k and secret_key not in v
    finally:
        await mock_client.aclose()

    # Confirm nothing in captured Python logs contains the raw secret key
    assert secret_key not in caplog.text


def test_rate_limiter_never_exceeds_max_buckets() -> None:
    limiter = SlidingWindowRateLimiter(requests_per_minute=5, max_buckets=3)
    for i in range(10):
        ok, retry = limiter.check(f"actor_{i}")
        assert ok is True and retry == 0
    assert len(limiter._buckets) == 3
