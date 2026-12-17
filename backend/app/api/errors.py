# 📡 free trading signals — daily picks: https://194-242-56-10.sslip.io/m/gh
"""Consistent `{"detail", "code"}` error payloads for every API response."""

from __future__ import annotations

import logging

from fastapi import FastAPI, HTTPException, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from app.schemas import APIError

logger = logging.getLogger("quantumpatch")


def api_error(status_code: int, detail: str, code: str) -> HTTPException:
    """Build an HTTPException whose body is `{"detail": ..., "code": ...}`."""
    return HTTPException(status_code=status_code, detail={"detail": detail, "code": code})


async def http_exception_handler(_request: Request, exc: HTTPException) -> JSONResponse:
    """Guarantee consistent {"detail", "code"} error payloads and preserve headers (e.g. Retry-After)."""
    if isinstance(exc.detail, dict) and "detail" in exc.detail and "code" in exc.detail:
        payload = exc.detail
    else:
        payload = APIError(detail=str(exc.detail), code=f"HTTP_{exc.status_code}").model_dump()
    return JSONResponse(status_code=exc.status_code, content=payload, headers=exc.headers)


async def validation_exception_handler(_request: Request, exc: RequestValidationError) -> JSONResponse:
    first_err = exc.errors()[0] if exc.errors() else {"msg": "Invalid request payload"}
    loc = ".".join(str(p) for p in first_err.get("loc", []))
    msg = f"{loc}: {first_err.get('msg')}" if loc else str(first_err.get("msg"))
    payload = APIError(detail=msg, code="VALIDATION_ERROR").model_dump()
    return JSONResponse(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, content=payload)


async def unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    logger.exception("Unhandled error on %s %s", request.method, request.url.path, exc_info=exc)
    payload = APIError(detail="Internal server error", code="INTERNAL_ERROR").model_dump()
    return JSONResponse(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, content=payload)


def register_exception_handlers(app: FastAPI) -> None:
    app.add_exception_handler(HTTPException, http_exception_handler)
    app.add_exception_handler(RequestValidationError, validation_exception_handler)
    app.add_exception_handler(Exception, unhandled_exception_handler)
