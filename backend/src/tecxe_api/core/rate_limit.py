"""Bounded in-memory sliding-window rate limiter.

Single-process only; replace with a shared store when the backend runs
multiple workers or replicas (Phase 29+).
"""

from __future__ import annotations

import threading
import time
from collections import deque
from typing import Hashable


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
