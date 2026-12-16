"""Shared collector contract and normalized event-envelope helpers."""

from __future__ import annotations

import json
import uuid
from abc import ABC, abstractmethod
from datetime import datetime, timezone
from typing import Any

SCHEMA_VERSION = "1.0"
MAX_EVENT_TYPE_LENGTH = 100
MAX_PAYLOAD_BYTES = 16_384

ALLOWED_SOURCES = (
    "process",
    "file",
    "network",
    "account",
    "system",
    "agent",
    "detection",
)
ALLOWED_CATEGORIES = ALLOWED_SOURCES

VALID_CAPABILITY_STATUSES = ("ok", "degraded", "unavailable", "disabled")


def _canonical_occurred_at(occurred_at: datetime | str | None) -> str:
    if occurred_at is None:
        dt = datetime.now(timezone.utc)
    elif isinstance(occurred_at, datetime):
        dt = occurred_at if occurred_at.tzinfo is not None else occurred_at.replace(tzinfo=timezone.utc)
        dt = dt.astimezone(timezone.utc)
    elif isinstance(occurred_at, str):
        text = occurred_at.strip()
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        try:
            dt = datetime.fromisoformat(text)
        except ValueError:
            raise ValueError("occurred_at is not a valid ISO-8601 timestamp") from None
        if dt.tzinfo is None:
            raise ValueError("occurred_at must include a timezone offset")
        dt = dt.astimezone(timezone.utc)
    else:
        raise ValueError("occurred_at has unsupported type")
    return dt.isoformat(timespec="microseconds")


def build_event(
    source: str,
    category: str,
    event_type: str,
    payload: dict[str, Any],
    occurred_at: datetime | str | None = None,
) -> dict[str, Any]:
    """Build a normalized EventEnvelope dict matching the backend EventIn rules.

    Raises ``ValueError`` on invalid source/category/event_type, non-dict or
    oversized payload (> 16 KiB encoded), or a malformed timestamp.
    """
    if source not in ALLOWED_SOURCES:
        raise ValueError(f"invalid source: {source!r}")
    if category not in ALLOWED_CATEGORIES:
        raise ValueError(f"invalid category: {category!r}")
    if not isinstance(event_type, str) or not event_type or len(event_type) > MAX_EVENT_TYPE_LENGTH:
        raise ValueError("event_type must be a non-empty string of at most 100 characters")
    if not isinstance(payload, dict):
        raise ValueError("payload must be a JSON object")
    encoded = json.dumps(payload, default=str)
    if len(encoded.encode("utf-8")) > MAX_PAYLOAD_BYTES:
        raise ValueError("payload exceeds 16 KiB")
    return {
        "event_id": str(uuid.uuid4()),
        "schema_version": SCHEMA_VERSION,
        "source": source,
        "category": category,
        "event_type": event_type,
        "occurred_at": _canonical_occurred_at(occurred_at),
        # Round-trip through JSON so the stored envelope contains only JSON types.
        "payload": json.loads(encoded),
    }


def make_envelope(
    source: str,
    category: str,
    event_type: str,
    payload: dict[str, Any],
    occurred_at: datetime | str | None = None,
) -> dict[str, Any]:
    """Alias for :func:`build_event` used by collectors."""
    return build_event(source, category, event_type, payload, occurred_at=occurred_at)


class Collector(ABC):
    """Protocol for OS collectors.

    Implementations expose ``name``, ``capabilities()`` and ``poll()``.
    ``poll()`` returns normalized envelopes built with :func:`build_event`.
    The first poll should establish a baseline and may return an empty list.
    """

    name: str = "collector"
    interval_seconds: float = 5.0

    @abstractmethod
    def capabilities(self) -> dict[str, Any]:
        """Return at least ``{"status": one of VALID_CAPABILITY_STATUSES}``."""

    @abstractmethod
    def poll(self) -> list[dict[str, Any]]:
        """Return zero or more normalized event envelopes."""

    def capability_status(self) -> str:
        try:
            status = str(self.capabilities().get("status", "ok"))
        except Exception:
            return "degraded"
        return status if status in VALID_CAPABILITY_STATUSES else "degraded"


class BaseCollector(Collector):
    """Convenience base class: tracks status/detail and converts errors."""

    name = "collector"
    interval_seconds = 5.0

    def __init__(self) -> None:
        self._status = "ok"
        self._detail = ""

    def capabilities(self) -> dict[str, Any]:
        caps: dict[str, Any] = {"status": self._status}
        if self._detail:
            caps["detail"] = self._detail
        return caps

    def _set_status(self, status: str, detail: str = "") -> None:
        if status not in VALID_CAPABILITY_STATUSES:
            status = "degraded"
        self._status = status
        self._detail = detail
