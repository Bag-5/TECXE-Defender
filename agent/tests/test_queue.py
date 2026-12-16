from __future__ import annotations

import sqlite3
import time
from datetime import datetime, timedelta, timezone

import pytest

from tecxe_agent.queue import EventQueue, MAX_BACKOFF_SECONDS

NOW = datetime.now(timezone.utc)


def make_event(n: int, occurred_at: datetime | None = None, payload: dict | None = None) -> dict:
    when = occurred_at or datetime.now(timezone.utc)
    return {
        "event_id": f"00000000-0000-4000-8000-{n:012d}",
        "schema_version": "1.0",
        "source": "process",
        "category": "process",
        "event_type": "process.started",
        "occurred_at": when.isoformat(),
        "payload": payload if payload is not None else {"pid": n, "name": "test.exe"},
    }


@pytest.fixture()
def queue(tmp_path):
    return EventQueue(tmp_path / "queue.db", max_events=100, max_age_hours=72, max_bytes=1_000_000)


def test_enqueue_and_persistence_across_reopen(tmp_path):
    db_path = tmp_path / "queue.db"
    q = EventQueue(db_path)
    base = NOW
    assert q.enqueue(make_event(1, base)) is True
    assert q.enqueue(make_event(2, base + timedelta(seconds=1))) is True
    assert q.stats()["pending"] == 2
    q.close()

    reopened = EventQueue(db_path)
    assert reopened.pending_count() == 2
    batch = reopened.fetch_batch(10)
    assert [e["event_id"] for e in batch] == [make_event(1)["event_id"], make_event(2)["event_id"]]


def test_dedupe_by_event_id(queue):
    event = make_event(1)
    assert queue.enqueue(event) is True
    assert queue.enqueue(event) is False
    assert queue.pending_count() == 1


def test_enqueue_requires_event_id(queue):
    with pytest.raises(ValueError):
        queue.enqueue({"source": "process"})


def test_fetch_batch_limit_and_order(tmp_path):
    q = EventQueue(tmp_path / "q.db")
    base = NOW
    for n in (3, 1, 2):
        q.enqueue(make_event(n, base + timedelta(seconds=n)))
    batch = q.fetch_batch(2)
    assert [e["payload"]["pid"] for e in batch] == [1, 2]
    assert [e["payload"]["pid"] for e in q.fetch_batch(10)] == [1, 2, 3]


def test_ack_removes_events(queue):
    base = NOW
    queue.enqueue(make_event(1, base))
    queue.enqueue(make_event(2, base))
    removed = queue.ack([make_event(1)["event_id"], "missing-id"])
    assert removed == 1
    assert queue.pending_count() == 1
    assert queue.fetch_batch(10)[0]["event_id"] == make_event(2)["event_id"]


def test_nack_backoff_and_attempts(tmp_path):
    q = EventQueue(tmp_path / "q.db")
    base = NOW
    event = make_event(1, base)
    q.enqueue(event)
    fixed_now = time.time()
    q.nack([event["event_id"]], "boom", base_backoff_seconds=2.0, now=fixed_now)
    assert q.fetch_batch(10) == []  # scheduled in the future

    with sqlite3.connect(tmp_path / "q.db") as conn:
        attempts, next_attempt, last_error = conn.execute(
            "SELECT attempts, next_attempt_at, last_error FROM outbox WHERE event_id = ?",
            (event["event_id"],),
        ).fetchone()
    assert attempts == 1
    assert 1.0 <= next_attempt - fixed_now <= 3.0
    assert last_error == "boom"

    # Subsequent nacks grow exponentially (jitter 0.5..1.5) and are capped.
    last_delay = 0.0
    for attempt in range(2, 8):
        fixed_now += 1000.0
        q.nack([event["event_id"]], "boom", base_backoff_seconds=2.0, now=fixed_now)
        with sqlite3.connect(tmp_path / "q.db") as conn:
            attempts, next_attempt = conn.execute(
                "SELECT attempts, next_attempt_at FROM outbox WHERE event_id = ?",
                (event["event_id"],),
            ).fetchone()
        assert attempts == attempt
        delay = next_attempt - fixed_now
        assert 0 < delay <= MAX_BACKOFF_SECONDS
        last_delay = delay
    assert last_delay <= MAX_BACKOFF_SECONDS

    # Once due, the event is fetchable again.
    future = datetime.fromtimestamp(fixed_now + 1000, tz=timezone.utc)
    assert len(q.fetch_batch(10, now=future)) == 1


def test_retention_count_drops_oldest_and_increments_dropped(tmp_path):
    q = EventQueue(tmp_path / "q.db", max_events=3)
    base = NOW
    for n in range(1, 6):
        q.enqueue(make_event(n, base + timedelta(seconds=n)))
    stats = q.stats()
    assert stats["pending"] == 3
    assert stats["dropped"] == 2
    pids = [e["payload"]["pid"] for e in q.fetch_batch(10)]
    assert pids == [3, 4, 5]
    # Dropped counter persists across reopen.
    reopened = EventQueue(tmp_path / "q.db", max_events=3)
    assert reopened.stats()["dropped"] == 2


def test_retention_age_prunes_and_counts(tmp_path):
    q = EventQueue(tmp_path / "q.db", max_age_hours=1)
    now = NOW
    q.enqueue(make_event(1, now - timedelta(hours=5)), now=now)
    q.enqueue(make_event(2, now - timedelta(minutes=30)), now=now)
    stats = q.stats(now=now)
    assert stats["pending"] == 1
    assert stats["dropped"] == 1
    assert q.fetch_batch(10, now=now)[0]["payload"]["pid"] == 2


def test_prune_by_age_and_oldest_age_seconds(tmp_path):
    q = EventQueue(tmp_path / "q.db", max_age_hours=2)
    now = NOW
    q.enqueue(make_event(1, now - timedelta(minutes=30)), now=now)
    stats = q.stats(now=now)
    assert 1700 <= stats["oldest_age_seconds"] <= 1900
    later = now + timedelta(hours=3)
    assert q.prune(now=later) == 1
    assert q.pending_count() == 0
    assert q.stats(now=later)["dropped"] == 1


def test_retention_bytes_drops_oldest(tmp_path):
    q = EventQueue(tmp_path / "q.db", max_bytes=1024)
    base = NOW
    big = "x" * 400
    for n in range(1, 6):
        q.enqueue(make_event(n, base + timedelta(seconds=n), payload={"pid": n, "blob": big}), now=base)
    stats = q.stats(now=base)
    assert stats["pending"] < 5
    assert stats["dropped"] >= 1
    remaining = [e["payload"]["pid"] for e in q.fetch_batch(10)]
    assert remaining == list(range(remaining[0], 6))  # oldest were dropped


def test_stats_shape(queue):
    stats = queue.stats()
    assert set(stats) == {"pending", "dropped", "oldest_age_seconds", "db_bytes"}
    assert stats["pending"] == 0
    assert stats["dropped"] == 0
    assert stats["oldest_age_seconds"] == 0.0
    assert stats["db_bytes"] >= 0
