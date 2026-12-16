"""JSON-line logging with whitelisted fields and size-based rotation.

Log records never include credentials, Authorization headers, or full event
payloads: only the fields listed in ``ALLOWED_EXTRA_FIELDS`` are emitted.
"""

from __future__ import annotations

import json
import logging
import os
import sys
import time
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any

LOG_FILENAME = "agent.log"
MAX_LOG_BYTES = 2_000_000
BACKUP_COUNT = 3

ALLOWED_EXTRA_FIELDS = frozenset(
    {
        "event",
        "component",
        "collector",
        "event_id",
        "event_type",
        "count",
        "accepted",
        "duplicate",
        "rejected",
        "pending",
        "dropped",
        "status",
        "reason",
        "error",
        "error_type",
        "attempt",
        "retry_after",
        "status_code",
        "duration_ms",
        "endpoint_id",
        "batch_size",
    }
)

_MAX_FIELD_LENGTH = 500


class _WhitelistFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        entry: dict[str, Any] = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(record.created)),
            "level": record.levelname,
            "logger": record.name,
            "msg": _clip(record.getMessage()),
        }
        for key in ALLOWED_EXTRA_FIELDS:
            value = getattr(record, key, None)
            if value is None:
                continue
            if isinstance(value, (int, float, bool)):
                entry[key] = value
            else:
                entry[key] = _clip(str(value))
        if record.exc_info:
            # Exception type only; tracebacks can embed request details.
            entry["exc_type"] = getattr(record.exc_info[0], "__name__", "Exception") if record.exc_info[0] else "Exception"
        return json.dumps(entry, ensure_ascii=True, separators=(",", ":"))


def _clip(value: str) -> str:
    value = value.replace("\r", " ").replace("\n", " ")
    if len(value) > _MAX_FIELD_LENGTH:
        return value[: _MAX_FIELD_LENGTH - 3] + "..."
    return value


def setup_logging(
    data_dir: str | os.PathLike[str],
    level: int | str = logging.INFO,
    *,
    console: bool = True,
    filename: str = LOG_FILENAME,
) -> logging.Logger:
    """Configure the ``tecxe_agent`` logger tree. Idempotent."""
    logger = logging.getLogger("tecxe_agent")
    logger.setLevel(level)
    logger.propagate = False
    _clear_handlers(logger)

    formatter = _WhitelistFormatter()
    try:
        directory = Path(data_dir)
        directory.mkdir(parents=True, exist_ok=True)
        path = directory / filename
        file_handler = RotatingFileHandler(
            path, maxBytes=MAX_LOG_BYTES, backupCount=BACKUP_COUNT, encoding="utf-8"
        )
        file_handler.setFormatter(formatter)
        logger.addHandler(file_handler)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
    except OSError:
        # Logging must never prevent the agent from running.
        pass

    if console:
        stream_handler = logging.StreamHandler(sys.stdout)
        stream_handler.setFormatter(formatter)
        logger.addHandler(stream_handler)
    return logger


def _clear_handlers(logger: logging.Logger) -> None:
    for handler in list(logger.handlers):
        logger.removeHandler(handler)
        try:
            handler.close()
        except Exception:
            pass
