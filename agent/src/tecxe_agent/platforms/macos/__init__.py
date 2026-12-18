"""Phase 41: macOS platform adapter.

The Endpoint Security framework needs a signed system extension with an Apple
entitlement, which a Python agent cannot hold. macOS 13+ ships `eslogger`, an
Apple-signed CLI that streams the same Endpoint Security events as JSON lines.
This adapter:

- runs `eslogger exec` in the background when available (root + Full Disk Access),
- otherwise falls back to psutil-based process polling,
- reuses the portable Linux network/file collectors, which only use psutil and pathlib.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import threading
from collections import deque
from datetime import datetime, timezone
from typing import Any

from ...config import AgentConfig
from ...detection.process_rules import evaluate_process
from ..base import BaseCollector, Collector, build_event

MAX_BUFFERED = 5000


def parse_eslogger_exec(line: str) -> dict[str, Any] | None:
    """Convert one eslogger JSON line (event type exec) into a process payload."""
    try:
        doc = json.loads(line)
    except ValueError:
        return None
    exec_ev = (doc.get("event") or {}).get("exec")
    if not isinstance(exec_ev, dict):
        return None
    target = exec_ev.get("target") or {}
    executable = (target.get("executable") or {}).get("path") or ""
    args = exec_ev.get("args") or []
    audit = target.get("audit_token") or {}
    parent = (doc.get("process") or {}).get("audit_token") or {}
    payload: dict[str, Any] = {
        "pid": audit.get("pid"),
        "ppid": parent.get("pid"),
        "exe": executable,
        "name": executable.rsplit("/", 1)[-1],
        "cmdline": " ".join(str(a) for a in args)[:2048],
        "uid": audit.get("euid"),
        "signing_id": target.get("signing_id"),
        "team_id": target.get("team_id"),
        "platform_binary": target.get("is_platform_binary"),
        "collection": "eslogger",
    }
    indicators = evaluate_process(payload).get("indicators") or []
    if indicators:
        payload["indicators"] = list(indicators)
    return payload


class MacExecCollector(BaseCollector):
    name = "macos_exec_events"

    def __init__(self, config: AgentConfig) -> None:
        super().__init__()
        self.interval_seconds = 1.0
        self._pending: deque[tuple[datetime, dict[str, Any]]] = deque(maxlen=MAX_BUFFERED)
        self._proc: subprocess.Popen[str] | None = None
        binary = shutil.which("eslogger")
        if sys.platform != "darwin" or binary is None:
            self._set_status("unavailable", "eslogger not available (macOS 13+ required)")
            return
        try:
            self._proc = subprocess.Popen(
                [binary, "exec"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, bufsize=1
            )
        except OSError as exc:
            self._set_status("unavailable", f"eslogger failed to start: {exc}")
            return
        threading.Thread(target=self._reader, name="tecxe-eslogger", daemon=True).start()

    def _reader(self) -> None:
        assert self._proc is not None and self._proc.stdout is not None
        for line in self._proc.stdout:
            payload = parse_eslogger_exec(line)
            if payload is not None:
                self._pending.append((datetime.now(timezone.utc), payload))
        self._set_status("degraded", "eslogger exited (needs root and Full Disk Access)")

    def poll(self) -> list[dict[str, Any]]:
        events = []
        while self._pending:
            when, payload = self._pending.popleft()
            events.append(build_event("process", "process", "process.started", payload, when))
        return events


def collectors(config: AgentConfig) -> list[Collector]:
    from ..linux import LinuxFileCollector, LinuxNetworkCollector, LinuxProcessCollector

    exec_events = MacExecCollector(config)
    process: Collector = exec_events if exec_events.capability_status() == "ok" else LinuxProcessCollector(config)
    return [process, LinuxNetworkCollector(config), LinuxFileCollector(config)]


__all__ = ["MacExecCollector", "collectors", "parse_eslogger_exec"]
