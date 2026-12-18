"""Linux platform adapter using portable psutil and filesystem APIs."""

from __future__ import annotations

import hashlib
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import psutil

from ...config import AgentConfig
from ...detection.process_rules import evaluate_process
from ..base import BaseCollector, Collector, build_event

MAX_FILES = 2000
MAX_FILE_HASH_BYTES = 50 * 1024 * 1024


def _hash(path: Path) -> str | None:
    try:
        if path.stat().st_size > MAX_FILE_HASH_BYTES:
            return None
        digest = hashlib.sha256()
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
        return digest.hexdigest()
    except OSError:
        return None


class LinuxProcessCollector(BaseCollector):
    name = "linux_processes"

    def __init__(self, config: AgentConfig) -> None:
        super().__init__()
        self.interval_seconds = float(config.process_interval_seconds)
        self._baseline: set[tuple[int, float]] | None = None

    def poll(self) -> list[dict[str, Any]]:
        current: dict[tuple[int, float], dict[str, Any]] = {}
        denied = 0
        for proc in psutil.process_iter(["pid", "ppid", "name", "exe", "cmdline", "username", "create_time"], ad_value=None):
            try:
                info = proc.info
                pid = int(info["pid"])
                created = float(info.get("create_time") or 0)
                command = " ".join(str(part) for part in (info.get("cmdline") or []))[:2048]
                current[(pid, created)] = {
                    "pid": pid, "ppid": int(info.get("ppid") or 0),
                    "name": str(info.get("name") or ""), "exe": str(info.get("exe") or ""),
                    "cmdline": command, "username": str(info.get("username") or ""),
                    "create_time": created,
                }
            except (psutil.Error, OSError, TypeError, ValueError):
                denied += 1
        self._set_status("degraded" if denied else "ok", f"{denied} processes inaccessible" if denied else "")
        if self._baseline is None:
            self._baseline = set(current)
            return []
        previous = self._baseline
        self._baseline = set(current)
        events: list[dict[str, Any]] = []
        now = datetime.now(timezone.utc)
        for key in set(current) - previous:
            record = current[key]
            evaluation = evaluate_process(record)
            record["indicators"] = evaluation["indicators"]
            record["suspicious"] = bool(evaluation["suspicious"])
            events.append(build_event("process", "process", "process.started", record, now))
        for key in previous - set(current):
            events.append(build_event("process", "process", "process.stopped", {"pid": key[0]}, now))
        return events[:MAX_FILES]


class LinuxNetworkCollector(BaseCollector):
    name = "linux_network"

    def __init__(self, config: AgentConfig) -> None:
        super().__init__()
        self.interval_seconds = float(config.network_interval_seconds)
        self._baseline: set[tuple[str, int, str, int, str]] | None = None

    def poll(self) -> list[dict[str, Any]]:
        current: set[tuple[str, int, str, int, str]] = set()
        for conn in psutil.net_connections(kind="inet"):
            try:
                local = getattr(conn, "laddr", None)
                remote = getattr(conn, "raddr", None)
                status = str(getattr(conn, "status", ""))
                if not local or status not in {"LISTEN", "ESTABLISHED", "SYN_SENT"}:
                    continue
                current.add((str(local.ip), int(local.port), str(remote.ip) if remote else "", int(remote.port) if remote else 0, status))
            except (OSError, TypeError, ValueError):
                continue
        self._set_status("ok")
        if self._baseline is None:
            self._baseline = current
            return []
        new = current - self._baseline
        self._baseline = current
        now = datetime.now(timezone.utc)
        return [build_event("network", "network", "network.connection_opened", {"local_ip": la, "local_port": lp, "remote_ip": r, "remote_port": rp, "status": s}, now) for la, lp, r, rp, s in list(new)[:MAX_FILES]]


class LinuxFileCollector(BaseCollector):
    name = "linux_files"

    def __init__(self, config: AgentConfig) -> None:
        super().__init__()
        self.interval_seconds = float(config.file_interval_seconds)
        configured = [Path(p).expanduser() for p in config.file_watch_paths]
        self.paths = [p for p in configured if p.exists() and p.is_dir()]
        if not self.paths:
            self.paths = [Path(tempfile.gettempdir())]
        self._baseline: dict[str, tuple[int, float, str | None]] | None = None

    def poll(self) -> list[dict[str, Any]]:
        current: dict[str, tuple[int, float, str | None]] = {}
        for root in self.paths:
            try:
                for path in root.rglob("*"):
                    if len(current) >= MAX_FILES or not path.is_file():
                        continue
                    try:
                        stat = path.stat()
                        current[str(path)] = (int(stat.st_size), float(stat.st_mtime), _hash(path))
                    except OSError:
                        continue
            except OSError:
                continue
        self._set_status("ok" if current else "degraded", "no readable watch paths" if not current else "")
        if self._baseline is None:
            self._baseline = current
            return []
        previous = self._baseline
        changed = [path for path, meta in current.items() if previous.get(path) != meta]
        created = [path for path in current if path not in self._baseline]
        self._baseline = current
        now = datetime.now(timezone.utc)
        return [build_event("file", "file", "file.created" if path in created else "file.modified", {"path": path, "size": current[path][0], "sha256": current[path][2]}, now) for path in (changed + created)[:MAX_FILES]]


def collectors(config: AgentConfig) -> list[Collector]:
    from .proc_connector import LinuxExecEventCollector

    result: list[Collector] = [LinuxProcessCollector(config), LinuxNetworkCollector(config), LinuxFileCollector(config)]
    exec_events = LinuxExecEventCollector(config)
    if exec_events.capability_status() == "ok":
        result.append(exec_events)
    return result


__all__ = ["LinuxProcessCollector", "LinuxNetworkCollector", "LinuxFileCollector", "collectors"]
