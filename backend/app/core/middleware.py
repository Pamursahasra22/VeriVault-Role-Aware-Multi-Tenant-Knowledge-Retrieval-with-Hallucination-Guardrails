"""HTTP security headers, request correlation ID, and latency tracking middleware."""

from __future__ import annotations

import logging
import time
import uuid
from typing import Any

logger = logging.getLogger("sentinelrag.http")

SECURITY_HEADERS: dict[str, str] = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "X-XSS-Protection": "0",
}


def apply_security_headers(headers: Any, *, path: str) -> None:
    """Attach hardened HTTP security headers to every outgoing response."""
    for key, value in SECURITY_HEADERS.items():
        headers[key] = value
    if path.startswith("/api/"):
        headers["Cache-Control"] = "no-store"


def create_request_context_middleware() -> Any:
    """Build Starlette BaseHTTPMiddleware class for correlation IDs, timing, and security headers."""
    from starlette.middleware.base import BaseHTTPMiddleware
    from starlette.requests import Request
    from starlette.responses import Response

    class RequestContextMiddleware(BaseHTTPMiddleware):
        async def dispatch(self, request: Request, call_next: Any) -> Response:
            request_id = request.headers.get("X-Request-ID") or str(uuid.uuid4())
            request.state.request_id = request_id
            start = time.perf_counter()

            response: Response = await call_next(request)
            elapsed_ms = round((time.perf_counter() - start) * 1000, 2)

            response.headers["X-Request-ID"] = request_id
            response.headers["X-Response-Time-Ms"] = str(elapsed_ms)
            apply_security_headers(response.headers, path=request.url.path)

            logger.info(
                "http_request",
                extra={
                    "request_id": request_id,
                    "method": request.method,
                    "path": request.url.path,
                    "status_code": response.status_code,
                    "latency_ms": elapsed_ms,
                },
            )
            return response

    return RequestContextMiddleware
