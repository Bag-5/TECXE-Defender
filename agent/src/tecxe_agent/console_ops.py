"""Phase 62: read-only live-response console command handlers.

Only the fixed command allowlist defined by the backend is supported. Every
handler returns text output and never mutates endpoint state.
"""

from __future__ import annotations

import hashlib
import os
import platform
import sys
from pathlib import Path
from typing import Any

import psutil

MAX_FILE_HASH_BYTES = 64 * 1024 * 1024


def _process_list(_: dict[str, Any]) -> str:
    lines = ["PID\tPPID\tNAME\tCMD"]
    for proc in psutil.process_iter(["pid", "ppid", "name", "cmdline"]):
        info = proc.info
        cmd = " ".join(info.get("cmdline") or [])[:300]
        lines.append(f"{info.get('pid')}\t{info.get('ppid')}\t{info.get('name')}\t{cmd}")
        if len(lines) >= 2000:
            lines.append("... truncated at 2000 processes")
            break
    return "\n".join(lines)


def _connections(args: dict[str, Any]) -> str:
    state = str(args.get("state") or "all")
    lines = ["PROTO\tLOCAL\tREMOTE\tSTATUS\tPID"]
    for conn in psutil.net_connections(kind="inet"):
        status = (conn.status or "").lower()
        if state == "listening" and status != "listen":
            continue
        if state == "established" and status != "established":
            continue
        local = f"{conn.laddr.ip}:{conn.laddr.port}" if conn.laddr else ""
        remote = f"{conn.raddr.ip}:{conn.raddr.port}" if conn.raddr else ""
        proto = "tcp" if conn.type == 1 else "udp"
        lines.append(f"{proto}\t{local}\t{remote}\t{status or '-'}\t{conn.pid or '-'}")
        if len(lines) >= 4000:
            lines.append("... truncated at 4000 connections")
            break
    return "\n".join(lines)


def _file_hash(args: dict[str, Any]) -> str:
    raw = args.get("path")
    if not isinstance(raw, str) or not raw.strip() or len(raw) > 400:
        raise ValueError("path is required")
    path = Path(raw)
    if not path.is_absolute() or path.is_symlink():
        raise ValueError("path must be an absolute regular file")
    if not path.is_file():
        raise ValueError("file does not exist")
    if path.stat().st_size > MAX_FILE_HASH_BYTES:
        raise ValueError("file exceeds the 64 MiB hashing limit")
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return f"{digest.hexdigest()}  {path}"


def _autoruns(_: dict[str, Any]) -> str:
    entries: list[str] = []
    if sys.platform != "win32":
        paths = [
            Path.home() / ".bashrc",
            Path.home() / ".profile",
            Path.home() / ".zshrc",
        ]
        for p in paths:
            if p.is_file():
                entries.append(f"shellrc\t{p}")
        for d in (Path.home() / ".config" / "autostart",):
            if d.is_dir():
                for child in sorted(d.iterdir())[:200]:
                    entries.append(f"xdg_autostart\t{child}")
        return "\n".join(entries) or "no autorun entries found"
    try:
        import winreg  # type: ignore[import-not-found]
    except ImportError:
        return "registry access unavailable"
    run_keys = [
        (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
    ]
    for hive, key_path in run_keys:
        try:
            with winreg.OpenKey(hive, key_path) as key:
                index = 0
                while index < 200:
                    try:
                        name, value, _ = winreg.EnumValue(key, index)
                    except OSError:
                        break
                    entries.append(f"run_key\t{key_path}\t{name}\t{value}")
                    index += 1
        except OSError:
            continue
    startup = (
        Path(os.environ.get("APPDATA", "")) / r"Microsoft\Windows\Start Menu\Programs\Startup"
    )
    if startup.is_dir():
        for child in sorted(startup.iterdir())[:200]:
            entries.append(f"startup_folder\t{child}")
    return "\n".join(entries[:2000]) or "no autorun entries found"


_HANDLERS = {
    "process_list": _process_list,
    "connections": _connections,
    "file_hash": _file_hash,
    "autoruns": _autoruns,
}


def execute_console_command(command: str, args: dict[str, Any]) -> tuple[str, str]:
    """Execute one allowlisted read-only command. Returns (status, output_or_error)."""
    handler = _HANDLERS.get(command)
    if handler is None:
        return "failed", "command is not in the read-only console allowlist"
    try:
        return "succeeded", handler(args if isinstance(args, dict) else {})
    except Exception as exc:  # noqa: BLE001 - command errors are reported, never raised
        return "failed", f"{type(exc).__name__}: {str(exc)[:500]}"


def platform_summary() -> str:
    return f"{platform.system()} {platform.release()} {platform.machine()}"
