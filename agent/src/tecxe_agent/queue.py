"""Durable SQLite outbox for normalized event envelopes.

Semantics:
- ``enqueue`` is deduplicated by ``event_id`` (INSERT OR IGNORE).
- Capacity limits (count, bytes, age) drop the OLDEST events first and
  increment the persisted ``dropped_count`` meta counter so loss is surfaced
  through heartbeat telemetry and never happens silently.
- ``fetch_batch`` returns due events; ``ack`` removes acknowledged events;
  ``nack`` schedules a retry with capped exponential backoff plus jitter.
- WAL journal mode and one connection per operation make the outbox safe
  across restarts and across the runner's threads.
"""

from __future__ import annotations

import json
import os
import random
import sqlite3
import threading
import time
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable, Iterator

MAX_BACKOFF_SECONDS = 300.0
_SQL_IN_CHUNK = 400

_SCHEMA = """
CREATE TABLE IF NOT EXISTS outbox (
    event_id TEXT PRIMARY KEY,
    envelope TEXT NOT NULL,
    created_at TEXT NOT NULL,
    occurred_at TEXT NOT NULL,
    attempts INTEGER DEFAULT 0,
    next_attempt_at REAL DEFAULT 0,
    last_error TEXT
);
CREATE INDEX IF NOT EXISTS idx_outbox_next_attempt ON outbox(next_attempt_at);
CREATE INDEX IF NOT EXISTS idx_outbox_occurred_at ON outbox(occurred_at);
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT
);
CREATE TABLE IF NOT EXISTS response_action_results (
    action_id TEXT PRIMARY KEY,
    result_id TEXT NOT NULL UNIQUE,
    status TEXT NOT NULL,
    result_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);
"""


def _utc_now(now: datetime | None = None) -> datetime:
    if now is None:
        return datetime.now(timezone.utc)
    if now.tzinfo is None:
        return now.replace(tzinfo=timezone.utc)
    return now.astimezone(timezone.utc)


def _canonical_time(value: datetime | str) -> str:
    """Canonical UTC ISO-8601 string usable for lexicographic ordering."""
    if isinstance(value, str):
        text = value.strip()
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        try:
            dt = datetime.fromisoformat(text)
        except ValueError:
            dt = datetime.now(timezone.utc)
    elif isinstance(value, datetime):
        dt = value
    else:
        dt = datetime.now(timezone.utc)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat(timespec="microseconds")


class EventQueue:
    def __init__(
        self,
        db_path: str | os.PathLike[str],
        *,
        max_events: int = 10_000,
        max_age_hours: float = 72.0,
        max_bytes: int = 50_000_000,
    ) -> None:
        self.db_path = Path(db_path)
        self.max_events = max(1, int(max_events))
        self.max_age_hours = max(0.01, float(max_age_hours))
        self.max_bytes = max(1024, int(max_bytes))
        self._lock = threading.RLock()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    @classmethod
    def from_config(cls, config: Any, data_dir: str | os.PathLike[str] | None = None) -> "EventQueue":
        from .config import resolve_data_dir

        directory = resolve_data_dir(data_dir)
        return cls(
            directory / "queue.db",
            max_events=config.queue_max_events,
            max_age_hours=config.queue_max_age_hours,
            max_bytes=config.queue_max_bytes,
        )

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path), timeout=10.0)
        try:
            conn.execute("PRAGMA busy_timeout = 10000")
            conn.execute("PRAGMA synchronous = NORMAL")
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._lock, self._connect() as conn:
            conn.execute("PRAGMA journal_mode = WAL")
            conn.executescript(_SCHEMA)
            conn.execute("INSERT OR IGNORE INTO meta(key, value) VALUES ('dropped_count', '0')")

    # ------------------------------------------------------------------ writes
    def enqueue(self, envelope: dict[str, Any], now: datetime | None = None) -> bool:
        """Persist an event envelope. Returns False if it was a duplicate."""
        event_id = str(envelope.get("event_id") or "")
        if not event_id:
            raise ValueError("envelope is missing event_id")
        current = _utc_now(now)
        created_at = current.isoformat(timespec="microseconds")
        occurred_at = _canonical_time(
            envelope.get("occurred_at") or created_at
        )
        encoded = json.dumps(envelope, ensure_ascii=False, separators=(",", ":"), default=str)
        with self._lock, self._connect() as conn:
            cursor = conn.execute(
                "INSERT OR IGNORE INTO outbox"
                " (event_id, envelope, created_at, occurred_at, attempts, next_attempt_at, last_error)"
                " VALUES (?, ?, ?, ?, 0, 0, NULL)",
                (event_id, encoded, created_at, occurred_at),
            )
            inserted = cursor.rowcount > 0
            if inserted:
                self._enforce_limits(conn, current)
            else:
                # Still make sure an expired backlog is pruned while we're here.
                self._enforce_limits(conn, current)
            return inserted

    def _increment_dropped(self, conn: sqlite3.Connection, count: int) -> None:
        if count <= 0:
            return
        conn.execute(
            "UPDATE meta SET value = CAST(CAST(value AS INTEGER) + ? AS TEXT)"
            " WHERE key = 'dropped_count'",
            (int(count),),
        )

    def _drop_oldest(self, conn: sqlite3.Connection, count: int) -> int:
        if count <= 0:
            return 0
        rows = conn.execute(
            "SELECT event_id FROM outbox ORDER BY occurred_at ASC, created_at ASC, event_id ASC LIMIT ?",
            (int(count),),
        ).fetchall()
        ids = [row[0] for row in rows]
        if not ids:
            return 0
        conn.executemany("DELETE FROM outbox WHERE event_id = ?", [(i,) for i in ids])
        self._increment_dropped(conn, len(ids))
        return len(ids)

    def _enforce_limits(self, conn: sqlite3.Connection, now: datetime) -> int:
        dropped = 0
        # 1. Age-based retention.
        cutoff = (now - timedelta(hours=self.max_age_hours)).isoformat(timespec="microseconds")
        cursor = conn.execute("DELETE FROM outbox WHERE occurred_at < ?", (cutoff,))
        if cursor.rowcount and cursor.rowcount > 0:
            dropped += cursor.rowcount
            self._increment_dropped(conn, cursor.rowcount)

        # 2. Count limit.
        total = conn.execute("SELECT COUNT(*) FROM outbox").fetchone()[0]
        if total > self.max_events:
            dropped += self._drop_oldest(conn, total - self.max_events)

        # 3. Byte limit (encoded envelope bytes).
        total_bytes = conn.execute(
            "SELECT COALESCE(SUM(LENGTH(CAST(envelope AS BLOB))), 0) FROM outbox"
        ).fetchone()[0]
        if total_bytes > self.max_bytes:
            excess = total_bytes - self.max_bytes
            # Delete oldest rows until the excess is recovered.
            rows = conn.execute(
                "SELECT event_id, LENGTH(CAST(envelope AS BLOB)) FROM outbox"
                " ORDER BY occurred_at ASC, created_at ASC, event_id ASC"
            )
            to_delete: list[str] = []
            recovered = 0
            for event_id, size in rows:
                to_delete.append(event_id)
                recovered += int(size or 0)
                if recovered >= excess:
                    break
            if to_delete:
                conn.executemany("DELETE FROM outbox WHERE event_id = ?", [(i,) for i in to_delete])
                dropped += len(to_delete)
                self._increment_dropped(conn, len(to_delete))
        return dropped

    def prune(self, now: datetime | None = None) -> int:
        """Enforce retention limits. Returns the number of events dropped."""
        current = _utc_now(now)
        with self._lock, self._connect() as conn:
            return self._enforce_limits(conn, current)

    def fetch_batch(self, limit: int = 200, now: datetime | None = None) -> list[dict[str, Any]]:
        limit = max(1, min(500, int(limit)))
        current_ts = _utc_now(now).timestamp()
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT envelope FROM outbox WHERE next_attempt_at <= ?"
                " ORDER BY occurred_at ASC, created_at ASC, event_id ASC LIMIT ?",
                (current_ts, limit),
            ).fetchall()
        events: list[dict[str, Any]] = []
        for (encoded,) in rows:
            try:
                events.append(json.loads(encoded))
            except (ValueError, TypeError):
                continue
        return events

    def ack(self, event_ids: Iterable[str]) -> int:
        ids = [str(i) for i in event_ids if i]
        if not ids:
            return 0
        removed = 0
        with self._lock, self._connect() as conn:
            for start in range(0, len(ids), _SQL_IN_CHUNK):
                chunk = ids[start : start + _SQL_IN_CHUNK]
                placeholders = ",".join("?" for _ in chunk)
                cursor = conn.execute(
                    f"DELETE FROM outbox WHERE event_id IN ({placeholders})", chunk
                )
                removed += max(0, cursor.rowcount)
        return removed

    def nack(
        self,
        event_ids: Iterable[str],
        error: str = "",
        base_backoff_seconds: float = 2.0,
        *,
        now: float | datetime | None = None,
        rng: random.Random | None = None,
    ) -> int:
        """Mark events for retry with capped exponential backoff + jitter."""
        ids = [str(i) for i in event_ids if i]
        if not ids:
            return 0
        if isinstance(now, datetime):
            now_ts = _utc_now(now).timestamp()
        elif now is None:
            now_ts = time.time()
        else:
            now_ts = float(now)
        base = max(0.01, float(base_backoff_seconds))
        randomizer = rng or random
        updated = 0
        error_text = (error or "")[:500]
        with self._lock, self._connect() as conn:
            for start in range(0, len(ids), _SQL_IN_CHUNK):
                chunk = ids[start : start + _SQL_IN_CHUNK]
                placeholders = ",".join("?" for _ in chunk)
                rows = conn.execute(
                    f"SELECT event_id, attempts FROM outbox WHERE event_id IN ({placeholders})",
                    chunk,
                ).fetchall()
                for event_id, attempts in rows:
                    new_attempts = int(attempts or 0) + 1
                    exponent = min(new_attempts - 1, 20)
                    delay = base * (2 ** exponent)
                    jitter = randomizer.uniform(0.5, 1.5)
                    delay = min(MAX_BACKOFF_SECONDS, delay * jitter)
                    conn.execute(
                        "UPDATE outbox SET attempts = ?, next_attempt_at = ?, last_error = ?"
                        " WHERE event_id = ?",
                        (new_attempts, now_ts + delay, error_text, event_id),
                    )
                    updated += 1
        return updated

    # ------------------------------------------------------------------- reads
    def get_dropped_count(self) -> int:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT value FROM meta WHERE key = 'dropped_count'").fetchone()
        try:
            return int(row[0]) if row else 0
        except (TypeError, ValueError):
            return 0

    def get_response_action_result(self, action_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT result_id, status, result_json FROM response_action_results WHERE action_id = ?",
                (str(action_id),),
            ).fetchone()
        if row is None:
            return None
        try:
            result = json.loads(row[2])
        except (ValueError, TypeError):
            return None
        return {"result_id": row[0], "status": row[1], "result": result}

    def store_response_action_result(
        self, action_id: str, result_id: str, status: str, result: dict[str, Any]
    ) -> dict[str, Any]:
        encoded = json.dumps(result, ensure_ascii=False, separators=(",", ":"), default=str)
        if len(encoded.encode("utf-8")) > 8192:
            raise ValueError("response result exceeds 8 KiB")
        with self._lock, self._connect() as conn:
            conn.execute(
                "INSERT OR IGNORE INTO response_action_results"
                " (action_id, result_id, status, result_json, created_at) VALUES (?, ?, ?, ?, ?)",
                (str(action_id), str(result_id), str(status), encoded, _utc_now().isoformat()),
            )
        saved = self.get_response_action_result(action_id)
        if saved is None:
            raise RuntimeError("response result could not be persisted")
        return saved

    def pending_count(self) -> int:
        with self._lock, self._connect() as conn:
            return int(conn.execute("SELECT COUNT(*) FROM outbox").fetchone()[0])

    def stats(self, now: datetime | None = None) -> dict[str, Any]:
        current = _utc_now(now)
        with self._lock, self._connect() as conn:
            pending = int(conn.execute("SELECT COUNT(*) FROM outbox").fetchone()[0])
            oldest = conn.execute("SELECT MIN(occurred_at) FROM outbox").fetchone()[0]
            dropped_row = conn.execute(
                "SELECT value FROM meta WHERE key = 'dropped_count'"
            ).fetchone()
        oldest_age = 0.0
        if oldest:
            try:
                oldest_dt = datetime.fromisoformat(oldest)
                if oldest_dt.tzinfo is None:
                    oldest_dt = oldest_dt.replace(tzinfo=timezone.utc)
                oldest_age = max(0.0, (current - oldest_dt).total_seconds())
            except ValueError:
                oldest_age = 0.0
        try:
            dropped = int(dropped_row[0]) if dropped_row else 0
        except (TypeError, ValueError):
            dropped = 0
        try:
            db_bytes = self.db_path.stat().st_size
        except OSError:
            db_bytes = 0
        return {
            "pending": pending,
            "dropped": dropped,
            "oldest_age_seconds": round(oldest_age, 3),
            "db_bytes": int(db_bytes),
        }

    def close(self) -> None:
        """No persistent connection is held; provided for lifecycle symmetry."""
        return None
