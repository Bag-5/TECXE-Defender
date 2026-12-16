from __future__ import annotations

import json
import uuid
from datetime import datetime, timedelta, timezone

import pytest

from tecxe_agent.platforms.base import (
    ALLOWED_CATEGORIES,
    ALLOWED_SOURCES,
    build_event,
    make_envelope,
)


def validate_against_event_in(envelope: dict) -> None:
    """Mirror the backend EventIn rules (and keep the same constraints)."""
    assert set(envelope) == {
        "event_id",
        "schema_version",
        "source",
        "category",
        "event_type",
        "occurred_at",
        "payload",
    }
    assert isinstance(envelope["event_id"], str)
    assert 8 <= len(envelope["event_id"]) <= 64
    parsed_uuid = uuid.UUID(envelope["event_id"])
    assert str(parsed_uuid) == envelope["event_id"]
    assert envelope["schema_version"] == "1.0"
    assert envelope["source"] in ("process", "file", "network", "account", "system", "agent", "detection")
    assert envelope["category"] in ("process", "file", "network", "account", "system", "agent", "detection")
    assert envelope["source"] == envelope["source"].strip()
    assert envelope["source"] in ALLOWED_SOURCES
    assert envelope["category"] in ALLOWED_CATEGORIES
    assert isinstance(envelope["event_type"], str)
    assert 1 <= len(envelope["event_type"]) <= 100
    assert isinstance(envelope["occurred_at"], str)
    occurred = datetime.fromisoformat(envelope["occurred_at"])
    assert occurred.tzinfo is not None
    assert occurred.utcoffset() == timedelta(0)
    assert isinstance(envelope["payload"], dict)
    encoded = json.dumps(envelope["payload"], default=str).encode("utf-8")
    assert len(encoded) <= 16_384


def test_build_event_matches_backend_event_rules():
    envelope = build_event("process", "process", "process.started", {"pid": 4, "name": "x.exe"})
    validate_against_event_in(envelope)
    assert uuid.UUID(envelope["event_id"]).version == 4
    assert envelope["source"] == "process"


@pytest.mark.parametrize("source", ALLOWED_SOURCES)
@pytest.mark.parametrize("category", ALLOWED_CATEGORIES)
def test_all_source_category_combinations_valid(source, category):
    envelope = build_event(source, category, "test.event", {"ok": True})
    validate_against_event_in(envelope)


def test_each_event_gets_unique_uuid():
    ids = {build_event("agent", "agent", "agent.test", {})["event_id"] for _ in range(50)}
    assert len(ids) == 50


def test_make_envelope_alias():
    envelope = make_envelope("file", "file", "file.created", {"path": "x"})
    validate_against_event_in(envelope)


def test_occurred_at_normalizes_to_utc():
    when = datetime(2026, 5, 1, 14, 30, tzinfo=timezone(timedelta(hours=2)))
    envelope = build_event("system", "system", "system.test", {}, occurred_at=when)
    assert envelope["occurred_at"] == "2026-05-01T12:30:00.000000+00:00"
    validate_against_event_in(envelope)


def test_occurred_at_zulu_string_accepted():
    envelope = build_event("system", "system", "system.test", {}, occurred_at="2026-05-01T12:30:00Z")
    assert envelope["occurred_at"].endswith("+00:00")
    validate_against_event_in(envelope)


def test_occurred_at_naive_string_rejected():
    with pytest.raises(ValueError):
        build_event("system", "system", "system.test", {}, occurred_at="2026-05-01T12:30:00")
    with pytest.raises(ValueError):
        build_event("system", "system", "system.test", {}, occurred_at="not-a-date")


def test_naive_datetime_assumed_utc():
    envelope = build_event(
        "system", "system", "system.test", {}, occurred_at=datetime(2026, 5, 1, 12, 0)
    )
    validate_against_event_in(envelope)


def test_invalid_source_category_event_type():
    with pytest.raises(ValueError):
        build_event("bogus", "process", "process.started", {})
    with pytest.raises(ValueError):
        build_event("process", "bogus", "process.started", {})
    with pytest.raises(ValueError):
        build_event("process", "process", "", {})
    with pytest.raises(ValueError):
        build_event("process", "process", "x" * 101, {})
    with pytest.raises(ValueError):
        build_event("process", "process", "process.started", ["not", "a", "dict"])  # type: ignore[arg-type]


def test_payload_size_limit_16_kib():
    at_limit = {"blob": "a" * (16_384 - len('{"blob": ""}'))}
    envelope = build_event("agent", "agent", "agent.test", at_limit)
    validate_against_event_in(envelope)
    over_limit = {"blob": "a" * (16_384 + 1)}
    with pytest.raises(ValueError):
        build_event("agent", "agent", "agent.test", over_limit)


def test_payload_serialized_json_roundtrip():
    envelope = build_event(
        "agent", "agent", "agent.test", {"nested": {"vals": [1, 2, 3]}, "text": "unicode-\u00e9"}
    )
    assert envelope["payload"] == {"nested": {"vals": [1, 2, 3]}, "text": "unicode-\u00e9"}
    validate_against_event_in(envelope)
