"""Network connection and listening-port collector (psutil-based)."""

from __future__ import annotations

import logging
import socket
from datetime import datetime, timezone
from typing import Any

import psutil

from ...config import AgentConfig
from ..base import BaseCollector, build_event

log = logging.getLogger("tecxe_agent.collector.network")

COMMON_REMOTE_PORTS = frozenset({80, 443, 53, 123, 25, 587, 993, 995, 8080, 8443})
COMMON_LISTEN_PORTS = frozenset(
    {22, 25, 53, 80, 123, 135, 139, 443, 445, 587, 993, 995, 3389, 8080, 8443}
)
ACTIVE_STATUSES = frozenset({"ESTABLISHED", "SYN_SENT"})
MAX_TRACKED_CONNECTIONS = 10_000
_USER_WRITABLE_SEGMENTS = frozenset({"appdata", "temp", "downloads", "programdata"})

_SOCK_STREAM = getattr(socket, "SOCK_STREAM", 1)
_SOCK_DGRAM = getattr(socket, "SOCK_DGRAM", 2)


def _is_loopback(ip: str | None) -> bool:
    if not ip:
        return True
    text = str(ip)
    if text.startswith("127.") or text in ("::1", "0.0.0.0", "::", ""):
        return True
    if text.startswith("::ffff:127."):
        return True
    return False


def _user_writable(path: str) -> bool:
    if not path:
        return False
    segments = [seg for seg in path.replace("/", "\\").lower().split("\\") if seg]
    directories = set(segments[:-1])
    if directories & _USER_WRITABLE_SEGMENTS:
        return True
    if "public" in directories and "users" in directories:
        return True
    return False


def classify_connection(record: dict[str, Any] | None) -> list[str]:
    """Pure classification helper returning indicator names for a connection record."""
    if not isinstance(record, dict):
        return []
    indicators: list[str] = []
    status = str(record.get("status") or "").upper()
    try:
        remote_port = int(record.get("remote_port")) if record.get("remote_port") not in (None, "") else None
    except (TypeError, ValueError):
        remote_port = None
    try:
        local_port = int(record.get("local_port")) if record.get("local_port") not in (None, "") else None
    except (TypeError, ValueError):
        local_port = None

    is_listen = status == "LISTEN" or record.get("kind") == "listen"
    if is_listen:
        if local_port is not None and local_port not in COMMON_LISTEN_PORTS:
            indicators.append("non_standard_listen_port")
    elif status in ACTIVE_STATUSES or record.get("kind") == "connection":
        if remote_port is not None and remote_port not in COMMON_REMOTE_PORTS:
            indicators.append("non_standard_remote_port")

    process_exe = str(record.get("process_exe") or "")
    process_name = str(record.get("process_name") or "")
    if _user_writable(process_exe) or _user_writable(process_name):
        indicators.append("process_in_user_writable_path")
    return indicators


class NetworkCollector(BaseCollector):
    name = "network"

    def __init__(self, config: AgentConfig) -> None:
        super().__init__()
        self.interval_seconds = float(config.network_interval_seconds)
        self._baseline_keys: set[tuple[str, str, str, int | None]] | None = None
        self._process_cache: dict[int, tuple[str, str]] = {}

    def _process_info(self, pid: int | None) -> tuple[str, str]:
        if pid is None:
            return "", ""
        cached = self._process_cache.get(pid)
        if cached is not None:
            return cached
        name = ""
        exe = ""
        try:
            proc = psutil.Process(pid)
            name = proc.name() or ""
            try:
                exe = proc.exe() or ""
            except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess, OSError):
                exe = ""
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError, ValueError):
            name, exe = "", ""
        if len(self._process_cache) > 4096:
            self._process_cache.clear()
        self._process_cache[pid] = (name, exe)
        return name, exe

    @staticmethod
    def _proto(conn: Any) -> str:
        try:
            conn_type = conn.type
        except Exception:
            conn_type = None
        if conn_type == _SOCK_STREAM:
            return "tcp"
        if conn_type == _SOCK_DGRAM:
            return "udp"
        return "unknown"

    def _collect(self) -> tuple[bool, list[dict[str, Any]]]:
        try:
            connections = psutil.net_connections(kind="inet")
        except psutil.AccessDenied:
            self._set_status("degraded", "net_connections access denied")
            return False, []
        except Exception as exc:
            self._set_status("degraded", f"net_connections failed: {type(exc).__name__}")
            return False, []

        records: list[dict[str, Any]] = []
        for conn in connections:
            try:
                status = str(getattr(conn, "status", "") or "").upper()
                laddr = getattr(conn, "laddr", None)
                raddr = getattr(conn, "raddr", None)
                local_ip = str(laddr.ip) if laddr and laddr.ip else ""
                local_port = int(laddr.port) if laddr and laddr.port is not None else 0
                remote_ip = str(raddr.ip) if raddr and raddr.ip else ""
                remote_port = int(raddr.port) if raddr and raddr.port is not None else 0
                pid = getattr(conn, "pid", None)
                proto = self._proto(conn)

                if status == "LISTEN":
                    kind = "listen"
                elif status in ACTIVE_STATUSES and remote_ip and not _is_loopback(remote_ip):
                    kind = "connection"
                else:
                    continue

                process_name, process_exe = self._process_info(pid)
                indicators = classify_connection(
                    {
                        "status": status,
                        "kind": kind,
                        "local_port": local_port,
                        "remote_port": remote_port,
                        "process_name": process_name,
                        "process_exe": process_exe,
                    }
                )
                key = (proto, f"{local_ip}:{local_port}", f"{remote_ip}:{remote_port}", pid)
                record = {
                    "key": key,
                    "kind": kind,
                    "proto": proto,
                    "status": status,
                    "local_ip": local_ip,
                    "local_port": local_port,
                    "remote_ip": remote_ip,
                    "remote_port": remote_port,
                    "pid": pid,
                    "process_name": process_name,
                    "process_exe": process_exe,
                    "indicators": indicators,
                }
                records.append(record)
            except Exception:
                continue
        return True, records

    def poll(self) -> list[dict[str, Any]]:
        ok, records = self._collect()
        if not ok:
            return []
        self._set_status("ok")

        current_keys = {record["key"] for record in records}
        if self._baseline_keys is None:
            self._baseline_keys = current_keys
            return []

        now = datetime.now(timezone.utc)
        events: list[dict[str, Any]] = []
        for record in records[:MAX_TRACKED_CONNECTIONS]:
            if record["key"] in self._baseline_keys:
                continue
            if record["kind"] == "connection":
                payload = {
                    "local_ip": record["local_ip"],
                    "local_port": record["local_port"],
                    "remote_ip": record["remote_ip"],
                    "remote_port": record["remote_port"],
                    "status": record["status"],
                    "pid": record["pid"],
                    "process_name": record["process_name"],
                    "indicators": record["indicators"],
                }
                try:
                    events.append(
                        build_event("network", "network", "network.connection_opened", payload, occurred_at=now)
                    )
                except ValueError:
                    continue
            elif record["kind"] == "listen":
                payload = {
                    "local_ip": record["local_ip"],
                    "local_port": record["local_port"],
                    "pid": record["pid"],
                    "process_name": record["process_name"],
                    "indicators": record["indicators"],
                }
                try:
                    events.append(
                        build_event("network", "network", "network.port_listening", payload, occurred_at=now)
                    )
                except ValueError:
                    continue
        # Prune closed connections from tracked state.
        self._baseline_keys = current_keys
        return events
