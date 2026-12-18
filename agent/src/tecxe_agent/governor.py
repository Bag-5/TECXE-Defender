"""Phase 43: agent resource governance.

The agent must never slow the endpoint down. Each collection cycle the
governor samples the agent's own CPU and memory. When either is over budget
it applies backpressure:

- level 1: double all collector intervals,
- level 2: also pause collectors marked low priority (broad file scans),
- recovers one level at a time after several healthy samples.

Budgets come from config (`cpu_budget_percent`, `memory_budget_mb`). The
current level and measurements are reported in the heartbeat.
"""

from __future__ import annotations

import time
from typing import Any

import psutil

LOW_PRIORITY_COLLECTORS = {"file_integrity", "linux_files", "fim"}
RECOVERY_SAMPLES = 5
SAMPLE_INTERVAL_SECONDS = 10.0


class ResourceGovernor:
    def __init__(self, cpu_budget_percent: float = 5.0, memory_budget_mb: float = 150.0) -> None:
        self.cpu_budget = max(0.5, float(cpu_budget_percent))
        self.memory_budget = max(32.0, float(memory_budget_mb))
        self.level = 0
        self._healthy = 0
        self._last = 0.0
        self.cpu_percent = 0.0
        self.memory_mb = 0.0
        try:
            self._proc = psutil.Process()
            self._proc.cpu_percent(interval=None)
        except psutil.Error:  # pragma: no cover
            self._proc = None

    def sample(self, force: bool = False) -> int:
        now = time.monotonic()
        if self._proc is None or (not force and now - self._last < SAMPLE_INTERVAL_SECONDS):
            return self.level
        self._last = now
        try:
            cores = psutil.cpu_count() or 1
            self.cpu_percent = self._proc.cpu_percent(interval=None) / cores
            self.memory_mb = self._proc.memory_info().rss / (1024 * 1024)
        except psutil.Error:  # pragma: no cover
            return self.level
        return self.update(self.cpu_percent, self.memory_mb)

    def update(self, cpu_percent: float, memory_mb: float) -> int:
        over = cpu_percent > self.cpu_budget or memory_mb > self.memory_budget
        if over:
            self._healthy = 0
            self.level = min(2, self.level + 1)
        else:
            self._healthy += 1
            if self._healthy >= RECOVERY_SAMPLES and self.level > 0:
                self.level -= 1
                self._healthy = 0
        return self.level

    def interval_multiplier(self) -> float:
        return 2.0 if self.level >= 1 else 1.0

    def allows(self, collector_name: str) -> bool:
        return not (self.level >= 2 and collector_name in LOW_PRIORITY_COLLECTORS)

    def status(self) -> dict[str, Any]:
        return {
            "level": self.level,
            "cpu_percent": round(self.cpu_percent, 2),
            "memory_mb": round(self.memory_mb, 1),
            "cpu_budget_percent": self.cpu_budget,
            "memory_budget_mb": self.memory_budget,
        }
