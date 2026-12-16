"""Application error types and FastAPI exception handlers.

Every error response uses the same envelope:
    {"error": {"code": str, "message": str, "request_id": str | None, "details": ...}}

Internal details (stack traces, raw SQL, upstream messages) never reach the client;
they are logged server-side with the request ID.
"""

from __future__ import annotations

from typing import Any

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from tecxe_api.core.logging import get_logger, request_id_var

logger = get_logger(__name__)


class AppError(Exception):
    """Base class for expected, client-facing application errors."""

    status_code: int = 500
    code: str = "internal_error"
    message: str = "Internal server error."

    def __init__(
        self,
        message: str | None = None,
        *,
        details: Any = None,
        status_code: int | None = None,
        code: str | None = None,
    ) -> None:
        super().__init__(message or self.message)
        if message is not None:
            self.message = message
        if details is not None:
            self.details = details
        if status_code is not None:
            self.status_code = status_code
        if code is not None:
            self.code = code
        self.details: Any = getattr(self, "details", None)


class BadRequestError(AppError):
    status_code = 400
    code = "bad_request"
    message = "The request is invalid."


class UnauthorizedError(AppError):
    status_code = 401
    code = "unauthorized"
    message = "Authentication is required."


class ForbiddenError(AppError):
    status_code = 403
    code = "forbidden"
    message = "You do not have permission to perform this action."


class RateLimitedError(AppError):
    status_code = 429
    code = "rate_limited"
    message = "Too many requests."


class NotFoundError(AppError):
    status_code = 404
    code = "not_found"
    message = "The requested resource was not found."


class ConflictError(AppError):
    status_code = 409
    code = "conflict"
    message = "The request conflicts with the current state of the resource."


class ServiceUnavailableError(AppError):
    status_code = 503
    code = "service_unavailable"
    message = "The service is temporarily unavailable."


_HTTP_CODES: dict[int, str] = {
    400: "bad_request",
    401: "unauthorized",
    403: "forbidden",
    404: "not_found",
    405: "method_not_allowed",
    409: "conflict",
    413: "payload_too_large",
    415: "unsupported_media_type",
    422: "validation_error",
    429: "rate_limited",
    500: "internal_error",
    503: "service_unavailable",
}

_HTTP_MESSAGES: dict[int, str] = {
    400: "The request is invalid.",
    401: "Authentication is required.",
    403: "You do not have permission to perform this action.",
    404: "The requested resource was not found.",
    405: "The requested method is not allowed for this resource.",
    409: "The request conflicts with the current state of the resource.",
    413: "The request payload is too large.",
    415: "The request media type is not supported.",
    422: "The request could not be validated.",
    429: "Too many requests.",
    500: "Internal server error.",
    503: "The service is temporarily unavailable.",
}


def error_response(
    *,
    status_code: int,
    code: str,
    message: str,
    details: Any = None,
) -> JSONResponse:
    body: dict[str, Any] = {
        "error": {
            "code": code,
            "message": message,
            "request_id": request_id_var.get(),
        }
    }
    if details is not None:
        body["error"]["details"] = details
    return JSONResponse(status_code=status_code, content=body)


def _sanitize_validation_errors(exc: RequestValidationError) -> list[dict[str, str]]:
    """Keep field path and reason only; never echo submitted values back."""
    sanitized: list[dict[str, str]] = []
    for err in exc.errors():
        loc = ".".join(str(part) for part in err.get("loc", ()) if part != "body")
        sanitized.append(
            {
                "field": loc or "(request)",
                "reason": str(err.get("msg", "Invalid value")),
            }
        )
    return sanitized


async def _handle_app_error(_: Request, exc: AppError) -> JSONResponse:
    details = getattr(exc, "details", None)
    if exc.status_code >= 500:
        logger.error(
            "application error",
            extra={"event": "app_error", "status_code": exc.status_code, "code": exc.code},
        )
    else:
        logger.info(
            "application error",
            extra={"event": "app_error", "status_code": exc.status_code, "code": exc.code},
        )
    return error_response(
        status_code=exc.status_code,
        code=exc.code,
        message=exc.message,
        details=details,
    )


async def _handle_validation_error(
    _: Request, exc: RequestValidationError
) -> JSONResponse:
    return error_response(
        status_code=422,
        code="validation_error",
        message="The request could not be validated.",
        details=_sanitize_validation_errors(exc),
    )


async def _handle_http_exception(
    _: Request, exc: StarletteHTTPException
) -> JSONResponse:
    status_code = exc.status_code
    return error_response(
        status_code=status_code,
        code=_HTTP_CODES.get(status_code, "http_error" if status_code < 500 else "internal_error"),
        message=_HTTP_MESSAGES.get(
            status_code,
            "The request failed." if status_code < 500 else "Internal server error.",
        ),
    )


async def _handle_unexpected_error(_: Request, exc: Exception) -> JSONResponse:
    logger.error(
        "unhandled exception",
        extra={"event": "unhandled_exception"},
        exc_info=(type(exc), exc, exc.__traceback__),
    )
    return error_response(
        status_code=500,
        code="internal_error",
        message="Internal server error.",
    )


def register_exception_handlers(app: FastAPI) -> None:
    app.add_exception_handler(AppError, _handle_app_error)
    app.add_exception_handler(RequestValidationError, _handle_validation_error)
    app.add_exception_handler(StarletteHTTPException, _handle_http_exception)
    app.add_exception_handler(Exception, _handle_unexpected_error)
