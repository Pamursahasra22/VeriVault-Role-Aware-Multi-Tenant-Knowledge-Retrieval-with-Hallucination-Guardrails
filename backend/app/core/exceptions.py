"""Application exception hierarchy and safe, standardized JSON error formatting."""

from __future__ import annotations

from typing import Any


class AppError(Exception):
    """Base structured error safe to expose to API clients."""

    status_code: int = 500
    error_code: str = "internal_error"

    def __init__(
        self,
        message: str,
        *,
        status_code: int | None = None,
        error_code: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        if status_code is not None:
            self.status_code = status_code
        if error_code is not None:
            self.error_code = error_code
        self.details = details or {}


class AuthenticationError(AppError):
    status_code = 401
    error_code = "authentication_failed"


class AuthorizationError(AppError):
    status_code = 403
    error_code = "permission_denied"


class NotFoundError(AppError):
    status_code = 404
    error_code = "resource_not_found"


class ConflictError(AppError):
    status_code = 409
    error_code = "resource_conflict"


class ValidationFailedError(AppError):
    status_code = 422
    error_code = "validation_error"


class RateLimitError(AppError):
    status_code = 429
    error_code = "rate_limit_exceeded"

    def __init__(self, message: str = "Rate limit exceeded.", *, retry_after: int = 60) -> None:
        super().__init__(message, details={"retry_after_seconds": retry_after})
        self.retry_after = retry_after


class ExternalServiceError(AppError):
    status_code = 503
    error_code = "service_unavailable"


def format_error_envelope(
    *,
    error_code: str,
    message: str,
    request_id: str | None = None,
    details: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build a uniform, leak-free JSON error payload."""
    payload: dict[str, Any] = {
        "error": {
            "code": error_code,
            "message": message,
            "request_id": request_id or "unknown",
        }
    }
    if details:
        payload["error"]["details"] = details
    return payload


def register_exception_handlers(app: Any) -> None:
    """Attach global FastAPI exception handlers that prevent internal trace leaks."""
    from fastapi import Request
    from fastapi.exceptions import RequestValidationError
    from fastapi.responses import JSONResponse

    @app.exception_handler(AppError)
    async def handle_app_error(request: Request, exc: AppError) -> JSONResponse:
        request_id = getattr(request.state, "request_id", None)
        headers: dict[str, str] = {}
        if isinstance(exc, RateLimitError):
            headers["Retry-After"] = str(exc.retry_after)
        return JSONResponse(
            status_code=exc.status_code,
            content=format_error_envelope(
                error_code=exc.error_code,
                message=exc.message,
                request_id=request_id,
                details=exc.details,
            ),
            headers=headers,
        )

    @app.exception_handler(RequestValidationError)
    async def handle_validation_error(
        request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        request_id = getattr(request.state, "request_id", None)
        sanitized_errors = [
            {
                "field": ".".join(str(loc) for loc in err.get("loc", ())),
                "message": err.get("msg", "Invalid input"),
            }
            for err in exc.errors()
        ]
        return JSONResponse(
            status_code=422,
            content=format_error_envelope(
                error_code="validation_error",
                message="Request payload validation failed.",
                request_id=request_id,
                details={"fields": sanitized_errors},
            ),
        )

    @app.exception_handler(Exception)
    async def handle_unexpected_error(request: Request, _exc: Exception) -> JSONResponse:
        request_id = getattr(request.state, "request_id", None)
        return JSONResponse(
            status_code=500,
            content=format_error_envelope(
                error_code="internal_error",
                message="An unexpected server error occurred.",
                request_id=request_id,
            ),
        )
