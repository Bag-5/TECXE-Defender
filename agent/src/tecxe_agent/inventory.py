"""Phase 57 (agent side): installed software inventory.

Reported once at startup and then every INTERVAL seconds as
`system.software_inventory` events. Each event carries at most CHUNK items so
it stays under the 16 KiB payload limit; `chunk`/`chunks`/`snapshot_id` let the
backend reassemble a full snapshot.

Sources (no extra installs):
- Windows: registry Uninstall keys (HKLM 64/32-bit and HKCU)
- Debian/Ubuntu: dpkg-query; RHEL/Fedora/SUSE: rpm
- macOS: Info.plist of bundles in /Applications
"""

from __future__ import annotations

import plistlib
import shutil
import subprocess
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .platforms.base import BaseCollector, build_event

INTERVAL_SECONDS = 24 * 3600.0
CHUNK = 80
MAX_ITEMS = 5000


def _windows() -> list[dict[str, str]]:
    import winreg  # type: ignore[import-not-found]

    roots = [
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
        (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
    ]
    items: list[dict[str, str]] = []
    for hive, path in roots:
        try:
            key = winreg.OpenKey(hive, path)
        except OSError:
            continue
        with key:
            for i in range(winreg.QueryInfoKey(key)[0]):
                try:
                    with winreg.OpenKey(key, winreg.EnumKey(key, i)) as sub:
                        name = str(winreg.QueryValueEx(sub, "DisplayName")[0])
                        try:
                            version = str(winreg.QueryValueEx(sub, "DisplayVersion")[0])
                        except OSError:
                            version = ""
                        try:
                            vendor = str(winreg.QueryValueEx(sub, "Publisher")[0])
                        except OSError:
                            vendor = ""
                except OSError:
                    continue
                items.append({"name": name[:200], "version": version[:64], "vendor": vendor[:100], "ecosystem": "windows"})
    return items


def _run(cmd: list[str]) -> str:
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=60, check=False).stdout
    except (OSError, subprocess.SubprocessError):
        return ""


def _linux() -> list[dict[str, str]]:
    if shutil.which("dpkg-query"):
        out = _run(["dpkg-query", "-W", "-f=${Package}\t${Version}\n"])
        eco = "Debian"
    elif shutil.which("rpm"):
        out = _run(["rpm", "-qa", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\n"])
        eco = "Red Hat"
    else:
        return []
    items = []
    for line in out.splitlines():
        name, _, version = line.partition("\t")
        if name:
            items.append({"name": name[:200], "version": version[:64], "vendor": "", "ecosystem": eco})
    return items


def _macos() -> list[dict[str, str]]:
    items = []
    for app in Path("/Applications").glob("*.app"):
        try:
            info = plistlib.loads((app / "Contents" / "Info.plist").read_bytes())
        except (OSError, plistlib.InvalidFileException, ValueError):
            continue
        items.append(
            {
                "name": str(info.get("CFBundleName") or app.stem)[:200],
                "version": str(info.get("CFBundleShortVersionString") or "")[:64],
                "vendor": str(info.get("CFBundleIdentifier") or "")[:100],
                "ecosystem": "macos",
            }
        )
    return items


def collect_inventory() -> list[dict[str, str]]:
    try:
        if sys.platform == "win32":
            items = _windows()
        elif sys.platform == "darwin":
            items = _macos()
        else:
            items = _linux()
    except Exception:
        return []
    unique = {(i["name"], i["version"]): i for i in items}
    return sorted(unique.values(), key=lambda i: i["name"].lower())[:MAX_ITEMS]


def inventory_events(items: list[dict[str, str]]) -> list[dict[str, Any]]:
    snapshot_id = str(uuid.uuid4())
    chunks = [items[i : i + CHUNK] for i in range(0, len(items), CHUNK)] or [[]]
    now = datetime.now(timezone.utc)
    return [
        build_event(
            "system",
            "system",
            "system.software_inventory",
            {"snapshot_id": snapshot_id, "chunk": n, "chunks": len(chunks), "items": chunk},
            now,
        )
        for n, chunk in enumerate(chunks)
    ]


class SoftwareInventoryCollector(BaseCollector):
    name = "software_inventory"

    def __init__(self) -> None:
        super().__init__()
        self.interval_seconds = INTERVAL_SECONDS

    def poll(self) -> list[dict[str, Any]]:
        items = collect_inventory()
        self._set_status("ok" if items else "degraded", "" if items else "no package source found")
        return inventory_events(items) if items else []
