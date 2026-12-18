"""Phase 42: file integrity monitoring (FIM) for critical files.

Unlike the broad file collectors (Downloads, Temp...), FIM watches a short,
policy-defined list of sensitive files and directories (hosts file, sudoers,
SSH config, startup folders...) and reports content changes with before and
after SHA-256 hashes. The baseline is persisted to `<data_dir>/fim_baseline.json`
so changes made while the agent was stopped are still caught at startup.

Bounded: at most MAX_FILES files, MAX_HASH_BYTES per file.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .platforms.base import BaseCollector, build_event

MAX_FILES = 500
MAX_HASH_BYTES = 20 * 1024 * 1024


def default_fim_paths() -> list[str]:
    if sys.platform == "win32":
        root = os.environ.get("SystemRoot", r"C:\Windows")
        program_data = os.environ.get("ProgramData", r"C:\ProgramData")
        appdata = os.environ.get("APPDATA", "")
        paths = [
            rf"{root}\System32\drivers\etc\hosts",
            rf"{program_data}\Microsoft\Windows\Start Menu\Programs\StartUp",
        ]
        if appdata:
            paths.append(rf"{appdata}\Microsoft\Windows\Start Menu\Programs\Startup")
        return paths
    home = str(Path.home())
    return [
        "/etc/hosts",
        "/etc/passwd",
        "/etc/shadow",
        "/etc/sudoers",
        "/etc/sudoers.d",
        "/etc/ssh/sshd_config",
        "/etc/crontab",
        "/etc/cron.d",
        "/etc/ld.so.preload",
        f"{home}/.ssh/authorized_keys",
        "/Library/LaunchDaemons",
        "/Library/LaunchAgents",
    ]


def _sha256(path: Path) -> str | None:
    try:
        if path.stat().st_size > MAX_HASH_BYTES:
            return None
        h = hashlib.sha256()
        with path.open("rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


def snapshot(paths: list[str]) -> dict[str, dict[str, Any]]:
    result: dict[str, dict[str, Any]] = {}
    for raw in paths:
        root = Path(raw)
        try:
            candidates = [root] if root.is_file() else ([p for p in root.iterdir() if p.is_file()] if root.is_dir() else [])
        except OSError:
            continue
        for path in candidates:
            if len(result) >= MAX_FILES:
                return result
            try:
                st = path.stat()
            except OSError:
                continue
            result[str(path)] = {"sha256": _sha256(path), "size": st.st_size, "mode": st.st_mode}
    return result


class CriticalFileMonitor(BaseCollector):
    name = "fim"

    def __init__(self, paths: list[str] | None = None, state_dir: Path | None = None, interval_seconds: float = 60.0) -> None:
        super().__init__()
        self.paths = paths if paths is not None else default_fim_paths()
        self.interval_seconds = interval_seconds
        self.state_file = (state_dir / "fim_baseline.json") if state_dir else None
        self._baseline: dict[str, dict[str, Any]] | None = self._load()

    def _load(self) -> dict[str, dict[str, Any]] | None:
        if self.state_file and self.state_file.is_file():
            try:
                data = json.loads(self.state_file.read_text(encoding="utf-8"))
                return data if isinstance(data, dict) else None
            except (OSError, ValueError):
                return None
        return None

    def _save(self, data: dict[str, dict[str, Any]]) -> None:
        if not self.state_file:
            return
        try:
            self.state_file.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.state_file.with_suffix(".tmp")
            tmp.write_text(json.dumps(data), encoding="utf-8")
            os.replace(tmp, self.state_file)
        except OSError:
            pass

    def poll(self) -> list[dict[str, Any]]:
        current = snapshot(self.paths)
        self._set_status("ok" if current else "degraded", "" if current else "no readable critical paths")
        previous = self._baseline
        self._baseline = current
        if previous is None:
            self._save(current)
            return []
        now = datetime.now(timezone.utc)
        events: list[dict[str, Any]] = []
        for path in sorted(set(previous) | set(current)):
            before, after = previous.get(path), current.get(path)
            if before == after:
                continue
            change = "created" if before is None else "deleted" if after is None else "modified"
            if change == "modified" and before and after and before.get("sha256") == after.get("sha256"):
                change = "permissions_changed"
            payload = {
                "path": path,
                "change": change,
                "sha256_before": (before or {}).get("sha256"),
                "sha256_after": (after or {}).get("sha256"),
                "size": (after or before or {}).get("size"),
                "indicators": ["critical_file_changed"],
            }
            events.append(build_event("file", "file", "file.integrity_changed", payload, now))
        if events:
            self._save(current)
        return events
