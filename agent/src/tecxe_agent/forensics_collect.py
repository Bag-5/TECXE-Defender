"""Phase 63: bounded forensic artifact collectors for approved collections.

Every collector is read-only and size-bounded. Returned tuples are
(artifact_name, contact_bytes). Failures raise so the runner can record them.
"""

from __future__ import annotations

import json
import os
import platform
import sys
from pathlib import Path
from typing import Any

import psutil

MAX_ARTIFACT_BYTES = 16 * 1024 * 1024


def _cap(data: bytes) -> bytes:
    return data[:MAX_ARTIFACT_BYTES]


def _process_list(_: dict[str, Any]) -> bytes:
    rows = []
    for proc in psutil.process_iter(["pid", "ppid", "name", "cmdline", "username", "create_time"]):
        rows.append({k: (list(v) if isinstance(v, (list, tuple)) else v) for k, v in proc.info.items()})
        if len(rows) >= 3000:
            break
    return _cap(json.dumps(rows, default=str).encode("utf-8"))


def _network_connections(_: dict[str, Any]) -> bytes:
    rows = []
    for conn in psutil.net_connections(kind="inet"):
        rows.append(
            {
                "proto": "tcp" if conn.type == 1 else "udp",
                "local": f"{conn.laddr.ip}:{conn.laddr.port}" if conn.laddr else None,
                "remote": f"{conn.raddr.ip}:{conn.raddr.port}" if conn.raddr else None,
                "status": conn.status,
                "pid": conn.pid,
            }
        )
        if len(rows) >= 3000:
            break
    return _cap(json.dumps(rows, default=str).encode("utf-8"))


def _autoruns(_: dict[str, Any]) -> bytes:
    from .console_ops import execute_console_command

    status, output = execute_console_command("autoruns", {})
    return _cap(output.encode("utf-8", errors="replace"))


def _shell_history(_: dict[str, Any]) -> bytes:
    candidates = [
        Path.home() / ".bash_history",
        Path.home() / ".zsh_history",
        Path.home() / ".python_history",
        Path(os.environ.get("APPDATA", "")) / r"Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt",
    ]
    chunks: list[bytes] = []
    total = 0
    for path in candidates:
        try:
            if not path.is_file() or path.is_symlink():
                continue
            with path.open("rb") as handle:
                data = handle.read(min(2 * 1024 * 1024, MAX_ARTIFACT_BYTES - total))
        except OSError:
            continue
        header = f"\n===== {path} =====\n".encode("utf-8")
        chunks.append(header + data)
        total += len(header) + len(data)
        if total >= MAX_ARTIFACT_BYTES:
            break
    return _cap(b"".join(chunks) or b"no shell history files found\n")


def _event_logs(_: dict[str, Any]) -> bytes:
    if sys.platform != "win32":
        chunks: list[bytes] = []
        for path in (Path("/var/log/syslog"), Path("/var/log/auth.log"), Path("/var/log/messages")):
            try:
                if path.is_file():
                    with path.open("rb") as handle:
                        handle.seek(max(0, path.stat().st_size - 512 * 1024))
                        chunks.append(f"===== {path} =====\n".encode() + handle.read(512 * 1024))
            except OSError:
                continue
            if sum(len(c) for c in chunks) >= MAX_ARTIFACT_BYTES:
                break
        return _cap(b"".join(chunks) or b"no readable system logs found\n")
    import subprocess

    try:
        result = subprocess.run(
            ["wevtutil", "qe", "Security", "/c:100", "/rd:true", "/f:text"],
            capture_output=True,
            timeout=20,
            check=False,
        )
        return _cap(result.stdout or b"")
    except (OSError, subprocess.SubprocessError) as exc:
        raise RuntimeError(f"event log collection failed: {type(exc).__name__}") from exc


def _prefetch(_: dict[str, Any]) -> bytes:
    if sys.platform != "win32":
        raise RuntimeError("prefetch is only available on Windows")
    root = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "Prefetch"
    if not root.is_dir():
        raise RuntimeError("prefetch directory unavailable (requires elevated read access)")
    rows = []
    for child in sorted(root.iterdir())[:1000]:
        try:
            st = child.stat()
        except OSError:
            continue
        rows.append({"name": child.name, "size": st.st_size, "mtime": st.st_mtime})
    return _cap(json.dumps(rows, default=str).encode("utf-8"))


def _memory_dump(_: dict[str, Any]) -> bytes:
    raise RuntimeError("memory dump collection requires an approved external tool and is not bundled")


_COLLECTORS = {
    "process_list": ("process-list.json", _process_list),
    "network_connections": ("network-connections.json", _network_connections),
    "autoruns": ("autoruns.txt", _autoruns),
    "shell_history": ("shell-history.txt", _shell_history),
    "event_logs": ("event-logs.txt", _event_logs),
    "prefetch": ("prefetch.json", _prefetch),
    "memory_dump": ("memory-dump.bin", _memory_dump),
}


def collect_artifact(artifact_type: str) -> tuple[str, bytes]:
    spec = _COLLECTORS.get(artifact_type)
    if spec is None:
        raise ValueError(f"unsupported artifact type: {artifact_type}")
    name, collector = spec
    data = collector({})
    if len(data) > MAX_ARTIFACT_BYTES:
        raise ValueError("artifact exceeds local size bound")
    return name, data


def host_fingerprint() -> dict[str, str]:
    return {"hostname": platform.node(), "os": platform.system(), "version": platform.release()}
