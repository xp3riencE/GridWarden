"""Uniform JSON error responses: every error body is ``{"error": "<message>", ...}``.

Messages are fixed, generic strings: risk scores, rule names, stack traces and backend
details never reach clients.
"""

from __future__ import annotations

import logging

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

__all__ = [
    "ACCESS_DENIED",
    "AUTH_REQUIRED",
    "BLOCKED",
    "BUCKET_LOCKED",
    "GatewayError",
    "install_error_handlers",
]

logger = logging.getLogger(__name__)

AUTH_REQUIRED = "authentication required"
BLOCKED = "request blocked by security policy"
ACCESS_DENIED = "access to bucket denied"
BUCKET_LOCKED = "bucket is locked"
NOT_FOUND = "not found"
INVALID_NAME = "invalid bucket or object name"
TOO_LARGE = "object too large"
INTERNAL = "internal server error"


class GatewayError(Exception):
    """An error that maps to a JSON response (raised from sync code, handled centrally)."""

    def __init__(
        self,
        status_code: int,
        error: str,
        *,
        event_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> None:
        super().__init__(error)
        self.status_code = status_code
        self.error = error
        self.event_id = event_id
        self.headers = headers

    def body(self) -> dict[str, str]:
        body = {"error": self.error}
        if self.event_id is not None:
            body["event_id"] = self.event_id
        return body


def install_error_handlers(app: FastAPI) -> None:
    @app.exception_handler(GatewayError)
    async def _gateway_error(_: Request, exc: GatewayError) -> JSONResponse:
        return JSONResponse(exc.body(), status_code=exc.status_code, headers=exc.headers)

    @app.exception_handler(StarletteHTTPException)
    async def _http_error(_: Request, exc: StarletteHTTPException) -> JSONResponse:
        message = exc.detail if isinstance(exc.detail, str) and exc.detail else NOT_FOUND
        if exc.status_code == 404:
            message = NOT_FOUND
        elif exc.status_code == 405:
            message = "method not allowed"
        return JSONResponse(
            {"error": message}, status_code=exc.status_code, headers=getattr(exc, "headers", None)
        )

    @app.exception_handler(RequestValidationError)
    async def _validation_error(request: Request, exc: RequestValidationError) -> JSONResponse:
        body: dict[str, object] = {"error": "invalid request parameters"}
        if request.url.path.startswith("/admin/"):
            # Admins get field locations (never the submitted values).
            body["fields"] = [".".join(str(p) for p in err.get("loc", ())) for err in exc.errors()]
        return JSONResponse(body, status_code=422)

    @app.exception_handler(Exception)
    async def _unhandled(request: Request, exc: Exception) -> JSONResponse:
        logger.error(
            "unhandled error on %s %s: %s",
            request.method,
            request.url.path,
            type(exc).__name__,
            exc_info=exc,
        )
        return JSONResponse({"error": INTERNAL}, status_code=500)
