"""File integrity/activity collector (polling snapshots + SHA-256 hashing)."""

from __future__ import annotations

import hashlib
import logging
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ...config import AgentConfig
from ..base import BaseCollector, build_event

log = logging.getLogger("tecxe_agent.collector.files")

HASH_CHUNK_BYTES = 1024 * 1024
MAX_HASH_FILE_BYTES = 50 * 1024 * 1024  # 50 MB: larger files are tracked by metadata only
MAX_ENTRIES_PER_DIRECTORY = 2000
MAX_SCAN_DEPTH = 8


def sha256_file(path: str | os.PathLike[str]) -> str:
    """Return the lowercase hex SHA-256 of a file, streamed in 1 MiB chunks."""
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(HASH_CHUNK_BYTES)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def _same_file(previous: dict[str, Any], current: dict[str, Any]) -> bool:
    if previous.get("size") != current.get("size"):
        return False
    if previous.get("mtime") != current.get("mtime"):
        return False
    if previous.get("sha256") != current.get("sha256"):
        return False
    return True


def diff_snapshots(
    previous: dict[str, dict[str, Any]] | None,
    current: dict[str, dict[str, Any]] | None,
) -> list[dict[str, Any]]:
    """Compare two path->metadata snapshots.

    Returns a list of change dicts:
    ``{"path", "directory", "change": "created"|"modified"|"deleted", "size"?, "sha256"?}``.
    """
    previous = previous or {}
    current = current or {}
    changes: list[dict[str, Any]] = []

    for path in sorted(set(current) - set(previous)):
        meta = current[path] or {}
        item: dict[str, Any] = {
            "path": path,
            "directory": meta.get("directory") or os.path.dirname(path),
            "change": "created",
        }
        if meta.get("size") is not None:
            item["size"] = int(meta["size"])
        if meta.get("sha256") is not None:
            item["sha256"] = meta["sha256"]
        changes.append(item)

    for path in sorted(set(previous) & set(current)):
        old = previous[path] or {}
        new = current[path] or {}
        if _same_file(old, new):
            continue
        item = {
            "path": path,
            "directory": new.get("directory") or old.get("directory") or os.path.dirname(path),
            "change": "modified",
        }
        if new.get("size") is not None:
            item["size"] = int(new["size"])
        if new.get("sha256") is not None:
            item["sha256"] = new["sha256"]
        changes.append(item)

    for path in sorted(set(previous) - set(current)):
        meta = previous[path] or {}
        item = {
            "path": path,
            "directory": meta.get("directory") or os.path.dirname(path),
            "change": "deleted",
        }
        if meta.get("size") is not None:
            item["size"] = int(meta["size"])
        if meta.get("sha256") is not None:
            item["sha256"] = meta["sha256"]
        changes.append(item)

    return changes


class FileIntegrityCollector(BaseCollector):
    name = "files"

    def __init__(self, config: AgentConfig) -> None:
        super().__init__()
        self.interval_seconds = float(config.file_interval_seconds)
        self.watch_paths = list(config.file_watch_paths)
        self._previous: dict[str, dict[str, Any]] | None = None
        self._directory_caps: dict[str, dict[str, Any]] = {}

    # ---------------------------------------------------------------- scanner
    def _scan_directory(self, directory: str) -> tuple[dict[str, dict[str, Any]], dict[str, Any]]:
        entries: dict[str, dict[str, Any]] = {}
        info: dict[str, Any] = {"status": "ok", "entries": 0, "truncated": False}
        root = Path(directory)
        if not root.exists():
            info["status"] = "missing"
            return entries, info
        if not root.is_dir():
            info["status"] = "missing"
            info["error"] = "not a directory"
            return entries, info

        count = 0
        truncated = False
        unreadable = 0

        def _walk(current: Path, depth: int) -> None:
            nonlocal count, truncated, unreadable
            if depth > MAX_SCAN_DEPTH or truncated:
                return
            try:
                with os.scandir(current) as iterator:
                    for entry in iterator:
                        if count >= MAX_ENTRIES_PER_DIRECTORY:
                            truncated = True
                            return
                        try:
                            if entry.is_dir(follow_symlinks=False):
                                _walk(Path(entry.path), depth + 1)
                                continue
                            if not entry.is_file(follow_symlinks=False):
                                continue
                            stat = entry.stat(follow_symlinks=False)
                            size = int(stat.st_size)
                            mtime = float(stat.st_mtime)
                            sha: str | None = None
                            if size <= MAX_HASH_FILE_BYTES:
                                try:
                                    sha = sha256_file(entry.path)
                                except FileNotFoundError:
                                    continue
                                except (PermissionError, OSError):
                                    sha = None
                            path_str = os.path.normpath(entry.path)
                            entries[path_str] = {
                                "path": path_str,
                                "directory": directory,
                                "size": size,
                                "mtime": mtime,
                                "sha256": sha,
                            }
                            count += 1
                        except FileNotFoundError:
                            continue
                        except (PermissionError, OSError):
                            unreadable += 1
                            continue
            except FileNotFoundError:
                return
            except (PermissionError, OSError):
                unreadable += 1
                return

        _walk(root, 0)
        info["entries"] = len(entries)
        info["truncated"] = truncated
        if truncated or unreadable:
            info["status"] = "partial"
            if truncated:
                info["truncated_reason"] = f"entry cap {MAX_ENTRIES_PER_DIRECTORY} reached"
            if unreadable:
                info["unreadable"] = unreadable
        return entries, info

    def snapshot(self) -> tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]]]:
        combined: dict[str, dict[str, Any]] = {}
        dir_caps: dict[str, dict[str, Any]] = {}
        for directory in self.watch_paths:
            try:
                entries, info = self._scan_directory(directory)
            except Exception as exc:  # pragma: no cover - defensive
                entries, info = {}, {"status": "missing", "error": type(exc).__name__, "entries": 0}
            dir_caps[directory] = info
            combined.update(entries)
        return combined, dir_caps

    # ---------------------------------------------------------------- polling
    def poll(self) -> list[dict[str, Any]]:
        try:
            current, dir_caps = self.snapshot()
        except Exception as exc:  # pragma: no cover - defensive
            self._set_status("degraded", f"snapshot failed: {type(exc).__name__}")
            log.warning("file snapshot failed", extra={"collector": self.name, "error_type": type(exc).__name__})
            return []

        self._directory_caps = dir_caps
        any_readable = any(cap.get("status") in ("ok", "partial") for cap in dir_caps.values())
        all_ok = bool(dir_caps) and all(cap.get("status") == "ok" for cap in dir_caps.values())
        if not dir_caps or not any_readable:
            self._set_status("unavailable", "no watch directory readable")
        elif all_ok:
            self._set_status("ok")
        else:
            self._set_status("degraded", "one or more watch directories missing or truncated")

        now = datetime.now(timezone.utc)
        if self._previous is None:
            self._previous = current
            return []

        previous = self._previous
        changes = diff_snapshots(previous, current)
        self._previous = current
        events: list[dict[str, Any]] = []
        for change in changes:
            payload = {
                "path": change["path"],
                "directory": change.get("directory", ""),
                "change": change["change"],
            }
            if "size" in change:
                payload["size"] = change["size"]
            if "sha256" in change:
                payload["sha256"] = change["sha256"]
            try:
                events.append(build_event("file", "file", f"file.{change['change']}", payload, occurred_at=now))
            except ValueError:
                continue
        return events

    def capabilities(self) -> dict[str, Any]:
        caps = super().capabilities()
        caps["directories"] = dict(self._directory_caps)
        return caps
