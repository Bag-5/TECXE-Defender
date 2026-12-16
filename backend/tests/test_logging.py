from __future__ import annotations

import json
import logging

from tecxe_api.core.logging import JsonFormatter, request_id_var


def _make_record(msg: str, **extra: object) -> logging.LogRecord:
    record = logging.LogRecord(
        name="app.test",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg=msg,
        args=(),
        exc_info=None,
    )
    for key, value in extra.items():
        setattr(record, key, value)
    return record


def test_formats_as_single_line_json() -> None:
    record = _make_record("request completed", event="http_request", status_code=200)

    output = JsonFormatter().format(record)
    parsed = json.loads(output)

    assert "\n" not in output
    assert parsed["level"] == "INFO"
    assert parsed["logger"] == "app.test"
    assert parsed["message"] == "request completed"
    assert parsed["event"] == "http_request"
    assert parsed["status_code"] == 200
    assert "ts" in parsed


def test_includes_request_id_from_context() -> None:
    token = request_id_var.set("req-12345678")
    try:
        parsed = json.loads(JsonFormatter().format(_make_record("hello")))
    finally:
        request_id_var.reset(token)

    assert parsed["request_id"] == "req-12345678"


def test_ignores_unlisted_and_non_scalar_extras() -> None:
    record = _make_record(
        "hello",
        password="hunter2",
        duration_ms=12.5,
        path="/health/live",
    )
    record.unlisted = "should-not-appear"
    record.details = {"nested": "object"}

    output = JsonFormatter().format(record)
    parsed = json.loads(output)

    assert "password" not in output
    assert "hunter2" not in output
    assert "should-not-appear" not in output
    assert "details" not in parsed
    assert parsed["duration_ms"] == 12.5
    assert parsed["path"] == "/health/live"


def test_exception_info_is_included_as_text() -> None:
    try:
        raise ValueError("boom")
    except ValueError:
        import sys

        record = logging.LogRecord(
            name="app.test",
            level=logging.ERROR,
            pathname=__file__,
            lineno=1,
            msg="failure",
            args=(),
            exc_info=sys.exc_info(),
        )

    parsed = json.loads(JsonFormatter().format(record))

    assert "ValueError: boom" in parsed["exc_info"]
