"""In-process sliding-window per-IP rate limiter for FastAPI endpoints."""

from __future__ import annotations

import os
import threading
import time
from collections import deque
from typing import Callable

from fastapi import HTTPException, Request, status

from app.auth import client_ip

# Keys tracked before stale ones are swept (and, if that isn't enough, the least recently seen dropped),
# so a flood of distinct client addresses can't grow memory without bound.
MAX_TRACKED_KEYS = 50_000


class SlidingWindowRateLimiter:
    """Thread-safe sliding-window rate limiter keyed by (bucket, client_ip)."""

    def __init__(self, max_keys: int = MAX_TRACKED_KEYS) -> None:
        self._hits: dict[tuple[str, str], deque[float]] = {}
        self._lock = threading.Lock()
        self._max_keys = max_keys

    def _make_room(self, now: float, window_seconds: float) -> None:
        cutoff = now - window_seconds
        for key in [k for k, q in self._hits.items() if not q or q[-1] <= cutoff]:
            del self._hits[key]
        if len(self._hits) >= self._max_keys:
            oldest = sorted(self._hits, key=lambda k: self._hits[k][-1])
            for key in oldest[: len(self._hits) - self._max_keys // 2]:
                del self._hits[key]

    def reset(self) -> None:
        """Clear all recorded request timestamps (useful for test isolation)."""
        with self._lock:
            self._hits.clear()

    def check(self, bucket: str, client_ip: str, limit: int, window_seconds: float = 60.0) -> tuple[bool, int]:
        """Return (allowed, retry_after_seconds)."""
        now = time.monotonic()
        cutoff = now - window_seconds
        key = (bucket, client_ip)
        with self._lock:
            q = self._hits.get(key)
            if q is None:
                if len(self._hits) >= self._max_keys:
                    self._make_room(now, window_seconds)
                q = self._hits[key] = deque()
            while q and q[0] <= cutoff:
                q.popleft()
            if len(q) >= limit:
                retry_after = max(1, int(window_seconds - (now - q[0])) + 1)
                return False, retry_after
            q.append(now)
            return True, 0


rate_limiter = SlidingWindowRateLimiter()


def _client_ip(request: Request) -> str:
    # The connection's address, never a raw X-Forwarded-For header (any client can send one).
    # Behind Caddy, uvicorn's --proxy-headers already puts the real client address here
    # (see docker-compose.yml), the same address sign-in throttling uses (app.auth.client_ip).
    return client_ip(request) or "unknown"


def limit_requests(bucket: str, env_var: str, default_limit: int, window_seconds: float = 60.0) -> Callable[[Request], None]:
    """Build a FastAPI dependency enforcing a per-IP sliding-window limit."""

    def _dependency(request: Request) -> None:
        enabled = os.getenv("RATE_LIMIT_ENABLED", "true").strip().lower() not in ("0", "false", "no", "off")
        if not enabled:
            return
        try:
            limit = max(1, int(os.getenv(env_var, str(default_limit))))
        except ValueError:
            limit = default_limit

        allowed, retry_after = rate_limiter.check(
            bucket=bucket,
            client_ip=_client_ip(request),
            limit=limit,
            window_seconds=window_seconds,
        )
        if not allowed:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail={
                    "detail": "Rate limit exceeded. Please try again later.",
                    "code": "RATE_LIMIT_EXCEEDED",
                },
                headers={"Retry-After": str(retry_after)},
            )

    return _dependency
