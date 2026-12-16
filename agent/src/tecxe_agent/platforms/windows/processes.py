"""Windows process collector (psutil-based, baseline-first, PID-reuse safe)."""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any

import psutil

from ...config import AgentConfig
from ...detection.process_rules import evaluate_process
from ..base import BaseCollector, build_event

log = logging.getLogger("tecxe_agent.collector.processes")

MAX_CMDLINE_CHARS = 2048
MAX_TRACKED_PROCESSES = 10_000


def _safe_str(value: Any) -> str:
    if value is None:
        return ""
    return str(value)


class ProcessCollector(BaseCollector):
    name = "processes"

    def __init__(self, config: AgentConfig) -> None:
        super().__init__()
        self.interval_seconds = float(config.process_interval_seconds)
        self._baseline: dict[tuple[int, float], dict[str, Any]] | None = None

    # ------------------------------------------------------------- collection
    def _snapshot(self) -> dict[tuple[int, float], dict[str, Any]]:
        # Cheap basic attributes for every process; expensive fields (exe,
        # cmdline, username) are only fetched for PIDs not already known, which
        # keeps steady-state polling fast on Windows.
        known = self._baseline or {}
        processes: dict[tuple[int, float], dict[str, Any]] = {}
        denied = 0
        for proc in psutil.process_iter(["pid", "ppid", "name", "create_time"], ad_value=None):
            try:
                info = proc.info
                pid = info.get("pid")
                create_time = info.get("create_time")
                if pid is None:
                    continue
                create_time = float(create_time) if create_time is not None else 0.0
                record = {
                    "pid": int(pid),
                    "ppid": int(info.get("ppid") or 0),
                    "name": _safe_str(info.get("name")),
                    "exe": "",
                    "cmdline": "",
                    "username": "",
                    "create_time": create_time,
                }
                previous = known.get((record["pid"], create_time))
                if previous is not None:
                    record["exe"] = previous.get("exe", "")
                    record["cmdline"] = previous.get("cmdline", "")
                    record["username"] = previous.get("username", "")
                else:
                    try:
                        record["exe"] = _safe_str(proc.exe())
                    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError):
                        pass
                    try:
                        cmdline = proc.cmdline() or []
                        if isinstance(cmdline, (list, tuple)):
                            cmdline_text = " ".join(str(part) for part in cmdline if part is not None)
                        else:
                            cmdline_text = str(cmdline)
                        record["cmdline"] = cmdline_text[:MAX_CMDLINE_CHARS]
                    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError):
                        pass
                    try:
                        record["username"] = _safe_str(proc.username())
                    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError):
                        pass
                processes[(record["pid"], create_time)] = record
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError, ValueError):
                denied += 1
                continue
            except Exception:
                denied += 1
                continue
        if len(processes) > MAX_TRACKED_PROCESSES:
            newest = sorted(processes.items(), key=lambda item: item[0][1], reverse=True)
            processes = dict(newest[:MAX_TRACKED_PROCESSES])
        if denied:
            self._set_status("degraded", f"{denied} processes inaccessible")
        else:
            self._set_status("ok")
        return processes

    def poll(self) -> list[dict[str, Any]]:
        try:
            current = self._snapshot()
        except Exception as exc:  # pragma: no cover - defensive top-level guard
            self._set_status("degraded", f"snapshot failed: {type(exc).__name__}")
            log.warning("process snapshot failed", extra={"collector": self.name, "error_type": type(exc).__name__})
            return []

        now = datetime.now(timezone.utc)
        if self._baseline is None:
            self._baseline = current
            return []

        previous = self._baseline
        # Build pid -> record map (newest create_time wins) for parent resolution.
        by_pid: dict[int, dict[str, Any]] = {}
        for record in list(previous.values()) + list(current.values()):
            existing = by_pid.get(record["pid"])
            if existing is None or record["create_time"] > existing["create_time"]:
                by_pid[record["pid"]] = record

        events: list[dict[str, Any]] = []

        for key, record in current.items():
            if key in previous:
                continue
            parent = by_pid.get(record["ppid"]) if record["ppid"] and record["ppid"] != record["pid"] else None
            evaluation_input = dict(record)
            evaluation_input["parent_name"] = parent["name"] if parent else ""
            evaluation_input["parent_exe"] = parent["exe"] if parent else ""
            evaluation = evaluate_process(evaluation_input)
            payload = {
                "pid": record["pid"],
                "ppid": record["ppid"],
                "name": record["name"],
                "exe": record["exe"],
                "cmdline": record["cmdline"],
                "username": record["username"],
                "create_time": record["create_time"],
                "parent_name": evaluation_input["parent_name"],
                "parent_exe": evaluation_input["parent_exe"],
                "indicators": list(evaluation["indicators"]),
                "suspicious": bool(evaluation["suspicious"]),
            }
            try:
                events.append(build_event("process", "process", "process.started", payload, occurred_at=now))
            except ValueError:
                # Payload cannot exceed the limit at these bounds; skip if it somehow does.
                continue

        for key, record in previous.items():
            if key in current:
                continue
            payload = {
                "pid": record["pid"],
                "name": record["name"],
                "exe": record["exe"],
            }
            try:
                events.append(build_event("process", "process", "process.stopped", payload, occurred_at=now))
            except ValueError:
                continue

        self._baseline = current
        return events
