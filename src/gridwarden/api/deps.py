"""FastAPI dependencies: service lookup and admin authentication."""

from __future__ import annotations

import logging

from fastapi import Request

from .errors import GatewayError
from .security import constant_time_equals, resolve_client
from .services import Services

__all__ = ["get_services", "require_admin"]

logger = logging.getLogger(__name__)

ADMIN_HEADER = "x-admin-token"
MAX_ADMIN_TOKEN_LEN = 512


def get_services(request: Request) -> Services:
    services: Services | None = getattr(request.app.state, "services", None)
    if services is None:
        raise GatewayError(503, "service starting")
    return services


def require_admin(request: Request) -> Services:
    """Admin authentication: ``X-Admin-Token`` compared in constant time.

    503 when no admin token is configured (admin API disabled), 429 after repeated
    failures from one client, 401 for a missing or wrong token.
    """
    services = get_services(request)
    expected = services.settings.admin_token
    if expected is None or not expected.get_secret_value():
        raise GatewayError(503, "admin API disabled: no admin token configured")
    peer = request.client.host if request.client else None
    client = resolve_client(request.headers, peer, services.settings)
    limiter = services.admin_limiter
    if limiter.blocked(client.ip):
        raise GatewayError(
            429,
            "too many failed admin authentication attempts",
            headers={"Retry-After": str(int(limiter.window_seconds))},
        )
    provided = request.headers.get(ADMIN_HEADER, "")
    if (
        not provided
        or len(provided) > MAX_ADMIN_TOKEN_LEN
        or not constant_time_equals(provided, expected.get_secret_value())
    ):
        limiter.record_failure(client.ip)
        logger.warning("failed admin authentication from %s", client.ip)
        raise GatewayError(401, "admin authentication required")
    return services
