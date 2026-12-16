"""Endpoint identity helpers: device id, hostname, OS information."""

from __future__ import annotations

import os
import platform
import sys
import uuid
from pathlib import Path

_MACHINE_GUID_KEY = r"SOFTWARE\Microsoft\Cryptography"
_MACHINE_GUID_VALUE = "MachineGuid"


def _read_machine_guid() -> str | None:
    if sys.platform != "win32":
        return None
    try:
        import winreg

        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE, _MACHINE_GUID_KEY, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY
        ) as key:
            value, _reg_type = winreg.QueryValueEx(key, _MACHINE_GUID_VALUE)
        value = str(value).strip()
        return value or None
    except OSError:
        return None


def get_device_id(data_dir: str | os.PathLike[str] | None = None) -> str:
    """Return a stable device identifier.

    Prefers the Windows MachineGuid; falls back to a random UUID persisted in
    the agent data directory so it survives restarts. (This is a file-based
    fallback, not a derived hardware fingerprint.)
    """
    guid = _read_machine_guid()
    if guid:
        return guid
    if data_dir is None:
        from .config import resolve_data_dir

        data_dir = resolve_data_dir()
    path = Path(data_dir) / "device_id"
    try:
        existing = path.read_text(encoding="utf-8").strip()
        if existing:
            return existing
    except OSError:
        pass
    generated = str(uuid.uuid4())
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(generated, encoding="utf-8")
    except OSError:
        pass
    return generated


def get_hostname() -> str:
    return platform.node() or os.environ.get("COMPUTERNAME", "") or "unknown"


def get_os_info() -> dict[str, str]:
    try:
        system = platform.system() or "Windows"
    except Exception:
        system = "unknown"
    try:
        release = platform.release()
        version = platform.version()
        os_version = f"{release} ({version})" if release and version else (release or version or "")
    except Exception:
        os_version = ""
    return {
        "os_name": system,
        "os_version": os_version[:100],
        "architecture": (platform.machine() or "")[:64],
    }
