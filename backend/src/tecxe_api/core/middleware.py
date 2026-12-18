"""Request context middleware: request IDs and structured access logging."""

from __future__ import annotations

import re
import time
import uuid

from starlette.datastructures import Headers, MutableHeaders
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from tecxe_api.core.logging import get_logger, request_id_var
from tecxe_api.core.metrics import metrics

logger = get_logger("tecxe.access")

_REQUEST_ID_PATTERN = re.compile(r"^[A-Za-z0-9._-]{8,64}$")
_HEADER = "x-request-id"


def _resolve_request_id(headers: Headers) -> str:
    inbound = headers.get(_HEADER)
    if inbound and _REQUEST_ID_PATTERN.fullmatch(inbound):
        return inbound
    return uuid.uuid4().hex


class RequestContextMiddleware:
    """Pure ASGI middleware so it adds no body-buffering overhead.

    - Assigns/propagates `X-Request-ID` (untrusted inbound values are replaced).
    - Exposes the ID through a ContextVar for all log lines emitted during the request.
    - Emits one structured access log line per request.
    """

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        headers = Headers(scope=scope)
        request_id = _resolve_request_id(headers)
        token = request_id_var.set(request_id)

        started = time.perf_counter()
        status_code = 500
        response_started = False

        async def send_wrapper(message: Message) -> None:
            nonlocal status_code, response_started
            if message["type"] == "http.response.start":
                response_started = True
                status_code = int(message["status"])
                MutableHeaders(scope=message).append("X-Request-ID", request_id)
            await send(message)

        try:
            await self.app(scope, receive, send_wrapper)
        finally:
            elapsed = time.perf_counter() - started
            duration_ms = round(elapsed * 1000, 2)
            final_status = status_code if response_started else 500
            # Use the matched route template, not the raw path, to keep label cardinality bounded.
            route = scope.get("route")
            route_path = getattr(route, "path", None) or "unmatched"
            method = scope.get("method", "")
            metrics.inc("tecxe_http_requests_total", method=method, route=route_path, status=final_status)
            metrics.observe("tecxe_http_request_duration_seconds", elapsed, method=method, route=route_path)
            client = scope.get("client")
            logger.info(
                "request completed",
                extra={
                    "event": "http_request",
                    "method": scope.get("method", ""),
                    "path": scope.get("path", ""),
                    "status_code": status_code if response_started else 500,
                    "duration_ms": duration_ms,
                    "client_ip": client[0] if client else None,
                },
            )
            request_id_var.reset(token)
