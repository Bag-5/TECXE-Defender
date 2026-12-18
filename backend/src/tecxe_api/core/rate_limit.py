"""Rate limiters.

- SlidingWindowLimiter: bounded in-memory, single process (default, zero cost).
- DatabaseLimiter: shared fixed window in the main database (Phase 36), for
  multiple workers/replicas without an extra service.
"""

from __future__ import annotations

import threading
import time
from collections import deque
from typing import TYPE_CHECKING, Hashable

if TYPE_CHECKING:
    from sqlalchemy.orm import Session, sessionmaker


class SlidingWindowLimiter:
    def __init__(self, max_events: int, window_seconds: float, max_keys: int = 10_000) -> None:
        if max_events < 1 or window_seconds <= 0 or max_keys < 1:
            raise ValueError("invalid rate limiter configuration")
        self._max_events = max_events
        self._window = window_seconds
        self._max_keys = max_keys
        self._events: dict[Hashable, deque[float]] = {}
        self._lock = threading.Lock()

    def allow(self, key: Hashable) -> bool:
        now = time.monotonic()
        cutoff = now - self._window
        with self._lock:
            bucket = self._events.get(key)
            if bucket is None:
                if len(self._events) >= self._max_keys:
                    self._evict_oldest(cutoff)
                bucket = deque()
                self._events[key] = bucket
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            if len(bucket) >= self._max_events:
                return False
            bucket.append(now)
            return True

    def reset(self) -> None:
        with self._lock:
            self._events.clear()

    def _evict_oldest(self, cutoff: float) -> None:
        # Drop empty/expired buckets first; if still full, drop the oldest key.
        expired = [k for k, v in self._events.items() if not v or v[-1] <= cutoff]
        for key in expired:
            self._events.pop(key, None)
        if len(self._events) >= self._max_keys:
            oldest_key = min(self._events, key=lambda k: self._events[k][-1])
            self._events.pop(oldest_key, None)


class DatabaseLimiter:
    """Phase 36: fixed-window limiter shared through the main database.

    Every backend process sees the same counts, so limits hold with several
    workers or replicas, without running Redis. One upsert per check.
    On database errors it fails open to the local limiter so an outage of the
    counter table never locks operators out.
    """

    def __init__(
        self,
        session_factory: "sessionmaker[Session]",
        namespace: str,
        max_events: int,
        window_seconds: int,
    ) -> None:
        if max_events < 1 or window_seconds < 1:
            raise ValueError("invalid rate limiter configuration")
        self._factory = session_factory
        self._ns = namespace
        self._max = max_events
        self._window = int(window_seconds)
        self._fallback = SlidingWindowLimiter(max_events, window_seconds)

    def allow(self, key: Hashable) -> bool:
        from sqlalchemy import delete

        from tecxe_api.models.ops import RateLimitBucket

        window_start = int(time.time()) // self._window * self._window
        bucket_key = f"{self._ns}:{key}"[:200]
        try:
            with self._factory() as db:
                dialect = db.bind.dialect.name if db.bind is not None else ""
                if dialect == "postgresql":
                    from sqlalchemy.dialects.postgresql import insert
                else:
                    from sqlalchemy.dialects.sqlite import insert
                table = RateLimitBucket.__table__
                stmt = insert(table).values(key=bucket_key, window_start=window_start, count=1)
                stmt = stmt.on_conflict_do_update(
                    index_elements=[table.c.key],
                    set_={
                        "count": _case_count(table, window_start),
                        "window_start": window_start,
                    },
                ).returning(table.c.count)
                count = int(db.execute(stmt).scalar_one())
                # Opportunistic cleanup of stale buckets, about 1% of calls.
                if hash((bucket_key, window_start, count)) % 100 == 0:
                    db.execute(
                        delete(table).where(table.c.window_start < window_start - self._window)
                    )
                db.commit()
            return count <= self._max
        except Exception:
            return self._fallback.allow(key)

    def reset(self) -> None:
        self._fallback.reset()


def _case_count(table, window_start: int):  # type: ignore[no-untyped-def]
    from sqlalchemy import case

    return case(
        (table.c.window_start == window_start, table.c.count + 1),
        else_=1,
    )


def build_limiter(
    backend: str,
    session_factory: "sessionmaker[Session] | None",
    namespace: str,
    max_events: int,
    window_seconds: int,
    max_keys: int = 10_000,
) -> "SlidingWindowLimiter | DatabaseLimiter":
    if backend == "database" and session_factory is not None:
        return DatabaseLimiter(session_factory, namespace, max_events, window_seconds)
    return SlidingWindowLimiter(max_events, window_seconds, max_keys=max_keys)
