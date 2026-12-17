# 📡 Trading signals: https://194-242-56-10.sslip.io/m/gh
"""Refuse request bodies over a size limit before any route reads them.

Without this, an endpoint that reads the whole body (the GitHub webhook does, to check its signature)
would buffer whatever a client sends. Checked twice: the declared Content-Length up front, and the bytes
actually received (a chunked request has no Content-Length).

QP_MAX_BODY_BYTES     limit for API requests (default 1 MiB; the largest legitimate body is a few KB)
QP_MAX_WEBHOOK_BYTES  limit for /api/webhooks/* (default 25 MiB, GitHub's own maximum payload)
"""

from __future__ import annotations

import json
import os

from fastapi import HTTPException

DEFAULT_MAX_BODY = 1024 * 1024
DEFAULT_MAX_WEBHOOK_BODY = 25 * 1024 * 1024


def _limit(name: str, default: int) -> int:
    try:
        return max(1, int(os.getenv(name, "")))
    except ValueError:
        return default


class _TooLarge(HTTPException):
    """Raised while a route reads the body. An HTTPException, so FastAPI's body parsing passes it on
    unchanged and the normal error handler answers 413."""

    def __init__(self, limit: int) -> None:
        super().__init__(413, detail={"detail": f"Request body too large (limit {limit} bytes)",
                                      "code": "PAYLOAD_TOO_LARGE"})


class BodySizeLimitMiddleware:
    def __init__(self, app) -> None:
        self.app = app

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        path = scope.get("path", "")
        limit = (_limit("QP_MAX_WEBHOOK_BYTES", DEFAULT_MAX_WEBHOOK_BODY) if path.startswith("/api/webhooks/")
                 else _limit("QP_MAX_BODY_BYTES", DEFAULT_MAX_BODY))

        for name, value in scope.get("headers", []):
            if name == b"content-length":
                try:
                    declared = int(value)
                except ValueError:
                    await _reject(send, 400, "Invalid Content-Length header", "INVALID_CONTENT_LENGTH")
                    return
                if declared > limit:
                    await _reject(send, 413, f"Request body too large (limit {limit} bytes)", "PAYLOAD_TOO_LARGE")
                    return

        received = 0
        response_started = False

        async def limited_receive():
            nonlocal received
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > limit:
                    raise _TooLarge(limit)
            return message

        async def tracking_send(message):
            nonlocal response_started
            if message["type"] == "http.response.start":
                response_started = True
            await send(message)

        try:
            await self.app(scope, limited_receive, tracking_send)
        except _TooLarge:
            if not response_started:
                await _reject(send, 413, f"Request body too large (limit {limit} bytes)", "PAYLOAD_TOO_LARGE")


async def _reject(send, status_code: int, detail: str, code: str) -> None:
    body = json.dumps({"detail": detail, "code": code}).encode()
    await send({"type": "http.response.start", "status": status_code,
                "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode()),
                            (b"connection", b"close")]})
    await send({"type": "http.response.body", "body": body})
