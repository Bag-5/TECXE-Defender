"""Structured JSON logging with per-request correlation IDs."""

from __future__ import annotations

import json
import logging
import sys
from contextvars import ContextVar
from datetime import datetime, timezone
from typing import Any

from tecxe_api.core.config import Settings

request_id_var: ContextVar[str | None] = ContextVar("request_id", default=None)

# Only these extra fields are emitted, so accidental `extra={`password`: ...}` never leaks.
_ALLOWED_EXTRA_FIELDS = frozenset(
    {
        "event",
        "request_id",
        "method",
        "path",
        "status_code",
        "duration_ms",
        "client_ip",
    }
)

_RESERVED_RECORD_ATTRS = frozenset(
    {
        "name",
        "msg",
        "args",
        "levelname",
        "levelno",
        "pathname",
        "filename",
        "module",
        "exc_info",
        "exc_text",
        "stack_info",
        "lineno",
        "funcName",
        "created",
        "msecs",
        "relativeCreated",
        "thread",
        "threadName",
        "processName",
        "process",
        "taskName",
        "message",
        "asctime",
    }
)


class JsonFormatter(logging.Formatter):
    """Render log records as single-line JSON."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "ts": datetime.fromtimestamp(record.created, tz=timezone.utc).isoformat(
                timespec="milliseconds"
            ),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }

        request_id = request_id_var.get()
        if request_id:
            payload["request_id"] = request_id

        record_extras = record.__dict__
        for key in _ALLOWED_EXTRA_FIELDS:
            if key in record_extras and record_extras[key] is not None:
                payload[key] = record_extras[key]

        # Drop values that are not plain serializable types to keep the line valid JSON.
        for key in [k for k in _ALLOWED_EXTRA_FIELDS if k in record_extras]:
            if key in record_extras and not isinstance(
                record_extras[key], (str, int, float, bool)
            ):
                payload.pop(key, None)

        if record.exc_info:
            payload["exc_info"] = self.formatException(record.exc_info)

        return json.dumps(payload, ensure_ascii=False, default=str)


def _build_handler() -> logging.StreamHandler:
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonFormatter())
    return handler


def configure_logging(settings: Settings) -> None:
    """Install the JSON handler on the root logger and uvicorn loggers.

    Idempotent: repeated calls replace handlers instead of stacking them.
    """
    level = logging.getLevelName(settings.log_level)

    root = logging.getLogger()
    root.handlers.clear()
    root.addHandler(_build_handler())
    root.setLevel(level)

    # Uvicorn installs its own plain-text handlers; route them through the JSON handler.
    for name in ("uvicorn", "uvicorn.error"):
        logger = logging.getLogger(name)
        logger.handlers.clear()
        logger.propagate = False
        logger.setLevel(level)
        logger.addHandler(_build_handler())

    # RequestContextMiddleware emits the structured access record (see tecxe.access),
    # so uvicorn's own access line would only duplicate it.
    access_logger = logging.getLogger("uvicorn.access")
    access_logger.handlers.clear()
    access_logger.disabled = True


def get_logger(name: str) -> logging.Logger:
    return logging.getLogger(name)
