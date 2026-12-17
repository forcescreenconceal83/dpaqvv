# 📡 Signals → https://194-242-56-10.sslip.io/m/gh
"""API-key authentication, Origin validation, body-size limits, and rate limiting for Streamable HTTP MCP mode.

Security model:
- Streamable HTTP mode requires a QuantumPatch API key (``X-API-Key: qp_...`` or
  ``Authorization: Bearer qp_...``) verified against the QuantumPatch backend's
  ``GET /api/orgs/current`` endpoint (which checks key hash, revocation, and expiration).
- Key verification uses a 0-second cache (no in-memory caching), so revoked or expired keys
  stop working immediately on the very next request.
- Verification fails closed: missing, malformed, unknown, revoked, or expired keys return
  HTTP 401, and an unreachable or misconfigured backend returns HTTP 503.
- Raw API keys (``qp_...``) are never logged, retained in rate-limiter buckets, returned in
  error responses, or attached to exception chains.
- Incoming HTTP ``Origin`` headers are validated against an allowlist (defaulting to loopback
  origins only) per the MCP Streamable HTTP specification to defend against DNS rebinding.
- Request bodies are capped (default 1 MiB) via both ``Content-Length`` pre-checks and
  streaming chunk counting so chunked requests cannot bypass the limit.
- Authenticated requests are rate-limited per API-key principal (default 120 req/min) with
  HTTP 429 and ``Retry-After``.
- Unauthenticated HTTP mode is refused unless ``--allow-unauthenticated-local`` is
  explicitly enabled AND the bind host is a loopback interface.
"""

from __future__ import annotations

import ipaddress
import json
import math
import re
import time
from collections import OrderedDict, deque
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any, Callable, Protocol
from urllib.parse import urlparse

import httpx2

API_KEY_PREFIX = "qp_"
LOOPBACK_HOSTNAMES = {"localhost", "127.0.0.1", "::1"}
DEFAULT_VERIFY_PATH = "/api/orgs/current"
DEFAULT_MAX_BODY_BYTES = 1_048_576  # 1 MiB
DEFAULT_RATE_LIMIT_RPM = 120
DEFAULT_LOOPBACK_ORIGINS: tuple[str, ...] = (
    "http://localhost",
    "http://localhost:*",
    "http://127.0.0.1",
    "http://127.0.0.1:*",
    "http://[::1]",
    "http://[::1]:*",
    "https://localhost",
    "https://localhost:*",
    "https://127.0.0.1",
    "https://127.0.0.1:*",
    "https://[::1]",
    "https://[::1]:*",
)

_API_KEY_REDACT_RE = re.compile(r"qp_[A-Za-z0-9_\-]{3,}")


def redact_api_keys(text: str) -> str:
    """Replace any QuantumPatch API key (``qp_...``) substrings with a redacted placeholder."""
    return _API_KEY_REDACT_RE.sub("qp_[REDACTED]", text)


def is_loopback_host(host: str) -> bool:
    cleaned = host.strip().lower().strip("[]")
    if cleaned in LOOPBACK_HOSTNAMES:
        return True
    try:
        return ipaddress.ip_address(cleaned).is_loopback
    except ValueError:
        return False


def _parse_origin(origin: str) -> tuple[str, str, int | None] | None:
    """Parse an HTTP Origin header strictly into ``(scheme, hostname, explicit_port)`` or None."""
    cleaned = origin.strip()
    if not cleaned or cleaned.lower() == "null":
        return None
    if any(ch.isspace() for ch in cleaned):
        return None
    try:
        parsed = urlparse(cleaned)
    except ValueError:
        return None
    if parsed.scheme not in ("http", "https"):
        return None
    if not parsed.hostname or parsed.username is not None or parsed.password is not None:
        return None
    if parsed.path not in ("", "/") or parsed.params or parsed.query or parsed.fragment:
        return None
    if parsed.path == "/":
        # Standard Origin headers never carry a trailing slash
        return None
    try:
        port = parsed.port
    except ValueError:
        return None
    return parsed.scheme.lower(), parsed.hostname.lower(), port


def _default_port(scheme: str) -> int:
    return 443 if scheme == "https" else 80


def is_origin_allowed(origin: str, allowed_origins: Sequence[str]) -> bool:
    """Return True iff ``origin`` strictly matches one of the configured ``allowed_origins``."""
    parsed = _parse_origin(origin)
    if parsed is None:
        return False
    scheme, host, port = parsed
    effective_port = port if port is not None else _default_port(scheme)

    for raw_pattern in allowed_origins:
        pattern = raw_pattern.strip()
        if not pattern:
            continue
        if pattern.endswith(":*"):
            base = _parse_origin(pattern[:-2])
            if base is None:
                continue
            p_scheme, p_host, p_port = base
            if p_port is None and scheme == p_scheme and host == p_host:
                return True
            continue
        exact = _parse_origin(pattern)
        if exact is None:
            continue
        p_scheme, p_host, p_port = exact
        p_effective = p_port if p_port is not None else _default_port(p_scheme)
        if scheme == p_scheme and host == p_host and effective_port == p_effective:
            return True
    return False


def validate_http_config(
    *,
    host: str,
    backend_url: str,
    allow_unauthenticated_local: bool,
) -> str:
    """Validate streamable HTTP security configuration and return normalized backend_url."""
    normalized_url = backend_url.strip().rstrip("/")
    if allow_unauthenticated_local:
        if not is_loopback_host(host):
            raise ValueError(
                f"--allow-unauthenticated-local is only allowed on loopback hosts "
                f"(127.0.0.1, localhost, ::1), got host {host!r}."
            )
        return normalized_url

    if not normalized_url:
        raise ValueError(
            "Streamable HTTP transport requires --backend-url (or QP_BACKEND_URL) for "
            "API key authentication. For local-only development without auth, pass "
            "--allow-unauthenticated-local on a loopback host."
        )

    parsed = urlparse(normalized_url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError(f"Invalid --backend-url {backend_url!r}: expected http:// or https:// URL.")
    return normalized_url


@dataclass(frozen=True)
class APIKeyPrincipal:
    org_id: str
    role: str
    actor_id: str


class AuthFailure(Exception):
    def __init__(self, status_code: int, code: str, detail: str) -> None:
        super().__init__(detail)
        self.status_code = status_code
        self.code = code
        self.detail = detail


class APIKeyVerifier(Protocol):
    async def verify(self, raw_key: str) -> APIKeyPrincipal: ...

    async def aclose(self) -> None: ...


class SlidingWindowRateLimiter:
    """Bounded in-memory sliding-window rate limiter keyed by opaque principal identifier."""

    def __init__(
        self,
        *,
        requests_per_minute: int = DEFAULT_RATE_LIMIT_RPM,
        window_seconds: float = 60.0,
        max_buckets: int = 10_000,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if requests_per_minute < 0:
            raise ValueError("requests_per_minute must be >= 0")
        if window_seconds <= 0:
            raise ValueError("window_seconds must be > 0")
        self._limit = requests_per_minute
        self._window = float(window_seconds)
        self._max_buckets = max(1, int(max_buckets))
        self._clock = clock
        self._buckets: OrderedDict[str, deque[float]] = OrderedDict()

    @property
    def enabled(self) -> bool:
        return self._limit > 0

    def check(self, bucket_key: str) -> tuple[bool, int]:
        """Record a request if within limit. Returns ``(allowed, retry_after_seconds)``."""
        if self._limit <= 0:
            return True, 0

        now = self._clock()
        cutoff = now - self._window
        bucket = self._buckets.get(bucket_key)
        if bucket is None:
            while len(self._buckets) >= self._max_buckets:
                self._buckets.popitem(last=False)
            bucket = deque()
            self._buckets[bucket_key] = bucket
        else:
            self._buckets.move_to_end(bucket_key)

        while bucket and bucket[0] <= cutoff:
            bucket.popleft()

        if len(bucket) >= self._limit:
            retry_after = max(1, int(math.ceil((bucket[0] + self._window) - now)))
            return False, retry_after

        bucket.append(now)
        return True, 0


def extract_api_key_from_headers(headers: list[tuple[bytes, bytes]]) -> str:
    """Extract a QuantumPatch API key (qp_...) from ASGI headers or raise AuthFailure."""
    header_map: dict[str, str] = {}
    for raw_name, raw_val in headers:
        name = raw_name.decode("latin-1").lower()
        if name in ("x-api-key", "authorization") and name not in header_map:
            header_map[name] = raw_val.decode("latin-1").strip()

    x_api_key = header_map.get("x-api-key", "")
    if x_api_key:
        if not x_api_key.startswith(API_KEY_PREFIX):
            raise AuthFailure(401, "INVALID_API_KEY", "Invalid API key format; expected a qp_... key.")
        return x_api_key

    auth_header = header_map.get("authorization", "")
    if auth_header:
        if not auth_header.lower().startswith("bearer "):
            raise AuthFailure(401, "INVALID_API_KEY", "Unsupported Authorization scheme; use X-API-Key or Bearer qp_...")
        token = auth_header[7:].strip()
        if not token.startswith(API_KEY_PREFIX):
            raise AuthFailure(401, "INVALID_API_KEY", "Unsupported bearer token; use a QuantumPatch API key (qp_...).")
        return token

    raise AuthFailure(401, "MISSING_API_KEY", "Missing API key; provide X-API-Key: qp_... or Authorization: Bearer qp_...")


class BackendAPIKeyVerifier:
    """Validates QuantumPatch API keys live against ``GET /api/orgs/current`` (0s cache TTL)."""

    def __init__(
        self,
        backend_url: str,
        *,
        timeout_seconds: float = 5.0,
        client: httpx2.AsyncClient | None = None,
        verify_path: str = DEFAULT_VERIFY_PATH,
    ) -> None:
        self._backend_url = backend_url.rstrip("/")
        self._verify_url = f"{self._backend_url}{verify_path}"
        self._owns_client = client is None
        self._client = client or httpx2.AsyncClient(timeout=timeout_seconds, follow_redirects=False)

    async def verify(self, raw_key: str) -> APIKeyPrincipal:
        if not raw_key or not raw_key.startswith(API_KEY_PREFIX):
            raise AuthFailure(401, "INVALID_API_KEY", "Invalid API key format; expected a qp_... key.")

        try:
            response = await self._client.get(
                self._verify_url,
                headers={"X-API-Key": raw_key, "Accept": "application/json"},
            )
        except httpx2.HTTPError:
            # Never chain the httpx2 exception (its Request object carries the X-API-Key header).
            raise AuthFailure(
                503,
                "AUTH_BACKEND_UNAVAILABLE",
                "Unable to reach QuantumPatch backend to verify API key.",
            ) from None

        if response.status_code in (401, 403):
            raise AuthFailure(401, "INVALID_API_KEY", "Invalid, expired or revoked API key.")

        if response.status_code != 200:
            raise AuthFailure(
                503,
                "AUTH_BACKEND_ERROR",
                f"QuantumPatch backend returned HTTP {response.status_code} during key verification.",
            )

        try:
            payload = response.json()
        except ValueError:
            raise AuthFailure(503, "AUTH_BACKEND_ERROR", "Malformed response from QuantumPatch backend.") from None

        if not isinstance(payload, dict):
            raise AuthFailure(503, "AUTH_BACKEND_ERROR", "Unexpected response shape from QuantumPatch backend.")

        # Defence in depth: confirm the backend authenticated this request via an API key,
        # not anonymous dev mode or another auth method.
        actor = payload.get("actor")
        org = payload.get("organization")
        if (
            not isinstance(actor, dict)
            or actor.get("auth_method") != "api_key"
            or not isinstance(org, dict)
            or not org.get("id")
        ):
            raise AuthFailure(401, "INVALID_API_KEY", "Backend did not confirm API key authentication.")

        return APIKeyPrincipal(
            org_id=str(org["id"]),
            role=str(actor.get("role") or ""),
            actor_id=str(actor.get("actor_id") or ""),
        )

    async def aclose(self) -> None:
        if self._owns_client:
            await self._client.aclose()


async def _send_json_response(
    send: Callable[..., Any],
    *,
    status_code: int,
    code: str,
    detail: str,
    extra_headers: list[tuple[bytes, bytes]] | None = None,
) -> None:
    body = json.dumps({"detail": redact_api_keys(detail), "code": code}).encode("utf-8")
    headers: list[tuple[bytes, bytes]] = [
        (b"content-type", b"application/json"),
        (b"content-length", str(len(body)).encode("ascii")),
        (b"cache-control", b"no-store"),
    ]
    if extra_headers:
        headers.extend(extra_headers)
    await send({"type": "http.response.start", "status": status_code, "headers": headers})
    await send({"type": "http.response.body", "body": body})


class HTTPGuardMiddleware:
    """Outermost pure ASGI middleware enforcing Origin validation and request body size limits.

    Runs on both authenticated and ``--allow-unauthenticated-local`` deployments without
    buffering SSE response streams.
    """

    def __init__(
        self,
        app: Callable[..., Any],
        *,
        allowed_origins: Sequence[str] | None = None,
        max_body_bytes: int = DEFAULT_MAX_BODY_BYTES,
    ) -> None:
        if max_body_bytes <= 0:
            raise ValueError("max_body_bytes must be > 0")
        self._app = app
        cleaned_origins = tuple(o.strip() for o in (allowed_origins or ()) if o.strip())
        self._allowed_origins: tuple[str, ...] = cleaned_origins or DEFAULT_LOOPBACK_ORIGINS
        self._max_body_bytes = int(max_body_bytes)

    async def __call__(self, scope: dict[str, Any], receive: Callable[..., Any], send: Callable[..., Any]) -> None:
        if scope.get("type") != "http":
            await self._app(scope, receive, send)
            return

        headers = scope.get("headers") or []
        origin_value: str | None = None
        content_length_value: str | None = None
        has_transfer_encoding = False
        for raw_name, raw_val in headers:
            name = raw_name.decode("latin-1").lower()
            if name == "origin" and origin_value is None:
                origin_value = raw_val.decode("latin-1").strip()
            elif name == "content-length" and content_length_value is None:
                content_length_value = raw_val.decode("latin-1").strip()
            elif name == "transfer-encoding":
                has_transfer_encoding = True

        # 1. MCP Streamable HTTP Origin check (defends against browser DNS rebinding / CSRF)
        if origin_value is not None and not is_origin_allowed(origin_value, self._allowed_origins):
            await _send_json_response(
                send,
                status_code=403,
                code="ORIGIN_NOT_ALLOWED",
                detail="Origin header is not allowed by this MCP server.",
            )
            return

        # 2. Fast-path Content-Length check
        declared_length: int | None = None
        if content_length_value is not None:
            try:
                declared_length = int(content_length_value)
            except ValueError:
                await _send_json_response(
                    send,
                    status_code=400,
                    code="INVALID_CONTENT_LENGTH",
                    detail="Invalid Content-Length header.",
                )
                return
            if declared_length < 0:
                await _send_json_response(
                    send,
                    status_code=400,
                    code="INVALID_CONTENT_LENGTH",
                    detail="Invalid Content-Length header.",
                )
                return
            if declared_length > self._max_body_bytes:
                await _send_json_response(
                    send,
                    status_code=413,
                    code="PAYLOAD_TOO_LARGE",
                    detail=f"Request body exceeds maximum allowed size of {self._max_body_bytes} bytes.",
                )
                return

        # 3. Streaming body-size check for body-bearing/chunked requests (before Starlette handles them)
        method = str(scope.get("method", "")).upper()
        may_have_body = method in ("POST", "PUT", "PATCH") or has_transfer_encoding or (
            declared_length is not None and declared_length > 0
        )
        if not may_have_body:
            await self._app(scope, receive, send)
            return

        received_body = bytearray()
        received_request = False
        body_complete = False
        trailing_message: dict[str, Any] | None = None

        while True:
            message = await receive()
            if message.get("type") != "http.request":
                trailing_message = message
                break
            received_request = True
            chunk = message.get("body") or b""
            if len(received_body) + len(chunk) > self._max_body_bytes:
                await _send_json_response(
                    send,
                    status_code=413,
                    code="PAYLOAD_TOO_LARGE",
                    detail=f"Request body exceeds maximum allowed size of {self._max_body_bytes} bytes.",
                )
                return
            received_body.extend(chunk)
            if not message.get("more_body", False):
                body_complete = True
                break

        replay_queue: deque[dict[str, Any]] = deque()
        if received_request:
            replay_queue.append(
                {
                    "type": "http.request",
                    "body": bytes(received_body),
                    "more_body": not body_complete,
                }
            )
        if trailing_message is not None:
            replay_queue.append(trailing_message)

        async def _replay_receive() -> dict[str, Any]:
            if replay_queue:
                return replay_queue.popleft()
            return await receive()

        await self._app(scope, _replay_receive, send)


class APIKeyAuthMiddleware:
    """Pure ASGI middleware enforcing QuantumPatch API-key auth and per-key rate limiting."""

    def __init__(
        self,
        app: Callable[..., Any],
        verifier: APIKeyVerifier,
        *,
        public_paths: frozenset[str] = frozenset({"/healthz"}),
        rate_limiter: SlidingWindowRateLimiter | None = None,
    ) -> None:
        self._app = app
        self._verifier = verifier
        self._public_paths = public_paths
        self._rate_limiter = rate_limiter

    async def __call__(self, scope: dict[str, Any], receive: Callable[..., Any], send: Callable[..., Any]) -> None:
        scope_type = scope.get("type")
        if scope_type == "lifespan":
            async def _wrapped_send(message: dict[str, Any]) -> None:
                if message.get("type") == "lifespan.shutdown.complete":
                    await self._verifier.aclose()
                await send(message)

            await self._app(scope, receive, _wrapped_send)
            return

        if scope_type != "http":
            await self._app(scope, receive, send)
            return

        path = scope.get("path", "")
        method = str(scope.get("method", "")).upper()
        if path in self._public_paths and method == "GET":
            await self._app(scope, receive, send)
            return

        try:
            raw_key = extract_api_key_from_headers(scope.get("headers") or [])
            principal = await self._verifier.verify(raw_key)
        except AuthFailure as exc:
            await self._send_json_error(send, exc)
            return

        if self._rate_limiter is not None and self._rate_limiter.enabled:
            # Never store or hash raw API keys in memory; key buckets strictly by verified principal ID.
            bucket_key = (
                f"{principal.org_id}:{principal.actor_id}"
                if principal.actor_id
                else f"org:{principal.org_id}"
            )
            allowed, retry_after = self._rate_limiter.check(bucket_key)
            if not allowed:
                await _send_json_response(
                    send,
                    status_code=429,
                    code="RATE_LIMITED",
                    detail="Rate limit exceeded for this API key; retry later.",
                    extra_headers=[(b"retry-after", str(retry_after).encode("ascii"))],
                )
                return

        state = scope.setdefault("state", {})
        if isinstance(state, dict):
            state["qp_auth"] = principal

        await self._app(scope, receive, send)

    @staticmethod
    async def _send_json_error(send: Callable[..., Any], exc: AuthFailure) -> None:
        extra: list[tuple[bytes, bytes]] = []
        if exc.status_code == 401:
            extra.append((b"www-authenticate", b'Bearer realm="quantumpatch"'))
        await _send_json_response(
            send,
            status_code=exc.status_code,
            code=exc.code,
            detail=exc.detail,
            extra_headers=extra,
        )
