"""Request-level security helpers: client identity, credential extraction, headers."""

from __future__ import annotations

import hmac
import ipaddress
import re
from dataclasses import dataclass

from starlette.datastructures import Headers
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from ..config import Settings

__all__ = [
    "API_CSP",
    "DASHBOARD_CSP",
    "ClientInfo",
    "SecurityHeadersMiddleware",
    "constant_time_equals",
    "extract_api_key",
    "resolve_client",
]

MAX_USER_AGENT = 256
MAX_CREDENTIAL_LEN = 512
UNKNOWN_IP = "unknown"
_COUNTRY_RE = re.compile(r"^[A-Z]{2}$")

DASHBOARD_CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    "connect-src 'self'; font-src 'self'; base-uri 'none'; form-action 'none'; "
    "frame-ancestors 'none'"
)
API_CSP = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"


@dataclass(frozen=True, slots=True)
class ClientInfo:
    ip: str
    country: str | None
    user_agent: str


def _normalise_ip(value: str) -> str | None:
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        return None


def resolve_client(headers: Headers, peer_host: str | None, settings: Settings) -> ClientInfo:
    """Client IP / country / user agent according to ``settings.trust_proxy_headers``.

    Proxy headers are honoured only when explicitly trusted; a malformed
    ``X-Forwarded-For`` entry falls back to the socket peer address.
    """
    peer = (peer_host or "").strip()
    ip = _normalise_ip(peer) or (peer[:64] if peer else UNKNOWN_IP)
    country: str | None = None
    if settings.trust_proxy_headers:
        forwarded = headers.get("x-forwarded-for", "")
        first = forwarded.split(",", 1)[0] if forwarded else ""
        candidate = _normalise_ip(first) if first else None
        if candidate:
            ip = candidate
        geo = headers.get("x-geo-country", "").strip().upper()
        if _COUNTRY_RE.fullmatch(geo):
            country = geo
    agent = headers.get("user-agent", "")
    agent = "".join(ch for ch in agent[:MAX_USER_AGENT] if ch.isprintable())
    return ClientInfo(ip=ip, country=country, user_agent=agent)


def extract_api_key(headers: Headers) -> str | None:
    """API key from ``Authorization: Bearer <key>`` or ``X-API-Key``; ``None`` if absent."""
    auth = headers.get("authorization")
    if auth:
        scheme, _, value = auth.partition(" ")
        if scheme.lower() == "bearer" and value.strip():
            return value.strip()[:MAX_CREDENTIAL_LEN]
        return ""  # present but malformed
    key = headers.get("x-api-key")
    if key is not None:
        return key.strip()[:MAX_CREDENTIAL_LEN]
    return None


def constant_time_equals(provided: str, expected: str) -> bool:
    return hmac.compare_digest(provided.encode("utf-8"), expected.encode("utf-8"))


class SecurityHeadersMiddleware:
    """Pure ASGI middleware adding defensive headers to every HTTP response."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        path: str = scope.get("path", "")
        dashboard = path == "/" or path.startswith("/static/")

        async def send_wrapper(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = list(message.get("headers", []))
                present = {k.lower() for k, _ in headers}

                def add(name: str, value: str) -> None:
                    if name.encode() not in present:
                        headers.append((name.encode(), value.encode()))

                add("x-content-type-options", "nosniff")
                add("x-frame-options", "DENY")
                add("referrer-policy", "no-referrer")
                add("content-security-policy", DASHBOARD_CSP if dashboard else API_CSP)
                add("cross-origin-opener-policy", "same-origin")
                add("cross-origin-resource-policy", "same-origin")
                add("permissions-policy", "camera=(), microphone=(), geolocation=()")
                add("cache-control", "no-cache" if dashboard else "no-store")
                message["headers"] = headers
            await send(message)

        await self.app(scope, receive, send_wrapper)
