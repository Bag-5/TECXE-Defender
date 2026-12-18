"""Phase 34: in-process metrics with Prometheus text output.

No Prometheus server is required: `/metrics` can be scraped by any compatible
tool when one exists, or just read by an operator. Memory use is bounded by
capping the number of label combinations.
"""

from __future__ import annotations

import threading
from collections import defaultdict

_MAX_SERIES = 2_000
# Request duration histogram buckets in seconds.
_BUCKETS = (0.01, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0)

LabelKey = tuple[str, tuple[tuple[str, str], ...]]


def _key(name: str, labels: dict[str, object]) -> LabelKey:
    return name, tuple(sorted((k, str(v)) for k, v in labels.items()))


def _fmt_labels(labels: tuple[tuple[str, str], ...], extra: tuple[tuple[str, str], ...] = ()) -> str:
    items = labels + extra
    if not items:
        return ""
    body = ",".join(
        f'{k}="{v.replace(chr(92), chr(92) * 2).replace(chr(34), chr(92) + chr(34))}"'
        for k, v in items
    )
    return "{" + body + "}"


class Metrics:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._counters: dict[LabelKey, float] = defaultdict(float)
        self._gauges: dict[LabelKey, float] = {}
        self._hist: dict[LabelKey, list[float]] = {}  # bucket counts + [sum, count]

    def _room(self) -> bool:
        return len(self._counters) + len(self._gauges) + len(self._hist) < _MAX_SERIES

    def inc(self, name: str, value: float = 1.0, **labels: object) -> None:
        key = _key(name, labels)
        with self._lock:
            if key in self._counters or self._room():
                self._counters[key] += value

    def set(self, name: str, value: float, **labels: object) -> None:
        key = _key(name, labels)
        with self._lock:
            if key in self._gauges or self._room():
                self._gauges[key] = value

    def observe(self, name: str, value: float, **labels: object) -> None:
        key = _key(name, labels)
        with self._lock:
            series = self._hist.get(key)
            if series is None:
                if not self._room():
                    return
                series = [0.0] * (len(_BUCKETS) + 2)
                self._hist[key] = series
            for i, bound in enumerate(_BUCKETS):
                if value <= bound:
                    series[i] += 1
            series[-2] += value
            series[-1] += 1

    def reset(self) -> None:
        with self._lock:
            self._counters.clear()
            self._gauges.clear()
            self._hist.clear()

    def render(self) -> str:
        lines: list[str] = []
        with self._lock:
            for (name, labels), value in sorted(self._counters.items()):
                lines.append(f"{name}{_fmt_labels(labels)} {value:g}")
            for (name, labels), value in sorted(self._gauges.items()):
                lines.append(f"{name}{_fmt_labels(labels)} {value:g}")
            for (name, labels), series in sorted(self._hist.items()):
                for i, bound in enumerate(_BUCKETS):
                    lines.append(
                        f"{name}_bucket{_fmt_labels(labels, (('le', f'{bound:g}'),))} {series[i]:g}"
                    )
                lines.append(f"{name}_bucket{_fmt_labels(labels, (('le', '+Inf'),))} {series[-1]:g}")
                lines.append(f"{name}_sum{_fmt_labels(labels)} {series[-2]:g}")
                lines.append(f"{name}_count{_fmt_labels(labels)} {series[-1]:g}")
        return "\n".join(lines) + "\n"


metrics = Metrics()
