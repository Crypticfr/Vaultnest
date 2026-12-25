"""Localhost Host validation and same-origin POST/DELETE enforcement (no CORS).

Implemented as a pure ASGI middleware (rather than BaseHTTPMiddleware) so it
adds minimal CPU overhead and never buffers StreamingResponse bodies.
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlsplit

from .errors import error_response

STATE_CHANGING_METHODS = frozenset({"POST", "DELETE"})

# Matches localhost, 127.0.0.1, or [::1], optionally followed by :port.
_LOOPBACK_HOST_RE = re.compile(
    r"^(localhost|127\.0\.0\.1|\[::1\])(?::([0-9]{1,5}))?\Z",
    re.IGNORECASE,
)


def _default_port(scheme: str) -> int:
    return 443 if scheme == "https" else 80


def _normalize_host(raw_host: str) -> str:
    return raw_host[1:-1].lower() if raw_host.startswith("[") and raw_host.endswith("]") else raw_host.lower()


def parse_host_header(raw_host: str, scheme: str) -> tuple[str, int] | None:
    """Validate a loopback-only Host header and return (normalized_host, port)."""
    match = _LOOPBACK_HOST_RE.match(raw_host)
    if match is None:
        return None
    host = _normalize_host(match.group(1))
    port_str = match.group(2)
    if port_str is not None:
        port = int(port_str)
        if not (1 <= port <= 65535):
            return None
    else:
        port = _default_port(scheme)
    return host, port


def parse_origin_header(raw_origin: str) -> tuple[str, str, int] | None:
    """Strictly parse an Origin header into (scheme, normalized_host, port).

    Returns None for 'null', non-http(s) schemes, userinfo, paths, or bad ports.
    """
    if not raw_origin or raw_origin.lower() == "null":
        return None
    # Use urlsplit after ensuring no whitespace/control chars or path/query/fragment.
    if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw_origin):
        return None
    parts = urlsplit(raw_origin)
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        return None
    if parts.username is not None or parts.password is not None:
        return None
    if parts.path not in ("", ) or parts.query or parts.fragment:
        return None
    if parts.hostname is None:
        return None
    try:
        port = parts.port if parts.port is not None else _default_port(scheme)
    except ValueError:
        return None
    if not (1 <= port <= 65535):
        return None
    return scheme, parts.hostname.lower(), port


def parse_referer_origin(raw_referer: str) -> tuple[str, str, int] | None:
    """Extract (scheme, normalized_host, port) from a Referer URL header."""
    if not raw_referer or any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw_referer):
        return None
    parts = urlsplit(raw_referer)
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        return None
    if parts.username is not None or parts.password is not None:
        return None
    if parts.hostname is None:
        return None
    try:
        port = parts.port if parts.port is not None else _default_port(scheme)
    except ValueError:
        return None
    if not (1 <= port <= 65535):
        return None
    return scheme, parts.hostname.lower(), port


def _get_header_values(headers: list[tuple[bytes, bytes]], name: bytes) -> list[str]:
    return [value.decode("latin-1") for key, value in headers if key.lower() == name]


class LocalSecurityMiddleware:
    """Pure ASGI middleware enforcing localhost Host headers and exact-origin POST/DELETE."""

    def __init__(self, app: Any) -> None:
        self.app = app

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        headers: list[tuple[bytes, bytes]] = scope.get("headers", [])
        scheme = str(scope.get("scheme", "http")).lower()
        if scheme not in ("http", "https"):
            response = error_response(400, "INVALID_SCHEME", "Unsupported URL scheme.")
            await response(scope, receive, send)
            return

        host_values = _get_header_values(headers, b"host")
        if len(host_values) != 1:
            response = error_response(400, "INVALID_HOST", "Invalid or missing Host header.")
            await response(scope, receive, send)
            return

        parsed_host = parse_host_header(host_values[0], scheme)
        if parsed_host is None:
            response = error_response(400, "INVALID_HOST", "Only localhost Host headers are allowed.")
            await response(scope, receive, send)
            return

        req_host, req_port = parsed_host
        method = str(scope.get("method", "")).upper()

        if method in STATE_CHANGING_METHODS:
            fetch_sites = _get_header_values(headers, b"sec-fetch-site")
            if any(val.strip().lower() == "cross-site" for val in fetch_sites):
                response = error_response(
                    403, "CROSS_ORIGIN_FORBIDDEN", "Cross-site requests are not allowed."
                )
                await response(scope, receive, send)
                return

            origin_values = _get_header_values(headers, b"origin")
            if origin_values:
                if len(origin_values) != 1:
                    response = error_response(
                        403, "CROSS_ORIGIN_FORBIDDEN", "Multiple Origin headers are not allowed."
                    )
                    await response(scope, receive, send)
                    return
                parsed_origin = parse_origin_header(origin_values[0])
                # Must match the request's exact scheme, host, AND port (not any localhost port).
                if parsed_origin != (scheme, req_host, req_port):
                    response = error_response(
                        403,
                        "CROSS_ORIGIN_FORBIDDEN",
                        "Origin header does not match request host and port.",
                    )
                    await response(scope, receive, send)
                    return
            else:
                referer_values = _get_header_values(headers, b"referer")
                if referer_values:
                    if len(referer_values) != 1:
                        response = error_response(
                            403,
                            "CROSS_ORIGIN_FORBIDDEN",
                            "Multiple Referer headers are not allowed.",
                        )
                        await response(scope, receive, send)
                        return
                    parsed_ref = parse_referer_origin(referer_values[0])
                    if parsed_ref != (scheme, req_host, req_port):
                        response = error_response(
                            403,
                            "CROSS_ORIGIN_FORBIDDEN",
                            "Referer header does not match request host and port.",
                        )
                        await response(scope, receive, send)
                        return

        await self.app(scope, receive, send)
