"""Fail-closed, fixed-catalog endpoint response actions.

This module never evaluates or executes command strings. Each operation accepts
only the typed parameters approved by the backend and verifies the target again
on the endpoint immediately before changing it.
"""

from __future__ import annotations

import hashlib
import os
import shutil
import sys
import tempfile
import uuid
from pathlib import Path
from typing import Any

import psutil

MAX_QUARANTINE_BYTES = 100 * 1024 * 1024
HASH_CHUNK_BYTES = 1024 * 1024
PROTECTED_PROCESS_NAMES = frozenset(
    {
        "system", "registry", "smss.exe", "csrss.exe", "wininit.exe",
        "services.exe", "lsass.exe", "winlogon.exe", "systemd", "init",
    }
)


def _digest(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(HASH_CHUNK_BYTES), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _process_result(action_id: str, parameters: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    pid = parameters.get("pid")
    expected_name = parameters.get("process_name")
    expected_create_time = parameters.get("process_create_time")
    if (
        isinstance(pid, bool) or not isinstance(pid, int) or pid <= 4
        or not isinstance(expected_name, str) or not expected_name.strip()
        or isinstance(expected_create_time, bool)
        or not isinstance(expected_create_time, (int, float))
        or float(expected_create_time) <= 0
    ):
        return "failed", {"verified": False, "reason": "invalid approved process identity"}
    if pid in {os.getpid(), os.getppid()} or expected_name.casefold() in PROTECTED_PROCESS_NAMES:
        return "failed", {"verified": False, "reason": "protected process target"}
    try:
        process = psutil.Process(pid)
        actual_name = process.name()
        actual_create_time = process.create_time()
    except psutil.NoSuchProcess:
        # Idempotent retry after a previous successful termination.
        return "succeeded", {"verified": True, "method": "process_absent", "pid": pid}
    except (psutil.AccessDenied, psutil.ZombieProcess, OSError):
        return "failed", {"verified": False, "reason": "process identity could not be verified", "pid": pid}
    if actual_name.casefold() != expected_name.casefold() or abs(actual_create_time - float(expected_create_time)) > 0.05:
        return "failed", {"verified": False, "reason": "process identity changed since approval", "pid": pid}
    try:
        process.terminate()
        process.wait(timeout=3.0)
    except psutil.NoSuchProcess:
        pass
    except psutil.TimeoutExpired:
        return "failed", {"verified": False, "reason": "process did not exit within the safe timeout", "pid": pid}
    except (psutil.AccessDenied, psutil.ZombieProcess, OSError):
        return "failed", {"verified": False, "reason": "process termination was denied", "pid": pid}
    try:
        verified = not psutil.pid_exists(pid)
    except Exception:
        verified = False
    if not verified:
        return "verification_failed", {"verified": False, "reason": "process remained after termination request", "pid": pid}
    return "succeeded", {"verified": True, "method": "terminate_and_wait", "pid": pid}


def _allowed_quarantine_roots() -> tuple[Path, ...]:
    home = Path.home()
    candidates = [
        Path(tempfile.gettempdir()),
        home / "Downloads",
        home / "AppData" / "Local" / "Temp",
        home / "AppData" / "Roaming" / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup",
        home / ".cache",
        home / ".local" / "share",
    ]
    roots: list[Path] = []
    for candidate in candidates:
        try:
            resolved = candidate.resolve(strict=True)
        except OSError:
            continue
        if resolved.is_dir() and resolved not in roots:
            roots.append(resolved)
    return tuple(roots)


def _quarantine_result(action_id: str, parameters: dict[str, Any], data_dir: Path) -> tuple[str, dict[str, Any]]:
    raw_path = parameters.get("path")
    expected_hash = parameters.get("sha256")
    if not isinstance(raw_path, str) or len(raw_path) > 2048 or not isinstance(expected_hash, str):
        return "failed", {"verified": False, "reason": "invalid approved file identity"}
    expected_hash = expected_hash.lower()
    if len(expected_hash) != 64 or any(ch not in "0123456789abcdef" for ch in expected_hash):
        return "failed", {"verified": False, "reason": "invalid approved file hash"}
    candidate = Path(raw_path)
    if not candidate.is_absolute():
        return "failed", {"verified": False, "reason": "file path must be absolute"}
    try:
        if candidate.is_symlink():
            return "failed", {"verified": False, "reason": "symbolic links are not quarantined"}
        source = candidate.resolve(strict=True)
        source_stat = source.stat(follow_symlinks=False)
    except OSError:
        # Idempotent retry when the target was moved by an earlier attempt.
        target_dir = data_dir / "quarantine"
        destination = target_dir / f"{action_id}-{candidate.name}"
        try:
            if destination.is_file() and _digest(destination) == expected_hash:
                return "succeeded", {
                    "verified": True,
                    "method": "quarantine_already_present",
                    "target": destination.name,
                    "sha256": expected_hash,
                    "quarantine_id": action_id,
                }
        except OSError:
            pass
        return "failed", {"verified": False, "reason": "file is missing or inaccessible"}
    if not source.is_file() or source_stat.st_size > MAX_QUARANTINE_BYTES:
        return "failed", {"verified": False, "reason": "target is not a bounded regular file"}
    try:
        if not any(source.is_relative_to(root) for root in _allowed_quarantine_roots()):
            return "failed", {"verified": False, "reason": "file is outside approved quarantine locations"}
    except (OSError, ValueError):
        return "failed", {"verified": False, "reason": "file location could not be verified"}
    try:
        if not source_stat.st_ino and sys.platform != "win32":
            return "failed", {"verified": False, "reason": "file identity is unavailable"}
        actual_hash = _digest(source)
    except OSError:
        return "failed", {"verified": False, "reason": "file could not be hashed"}
    if actual_hash != expected_hash:
        return "failed", {"verified": False, "reason": "file hash changed since approval"}

    quarantine = data_dir / "quarantine"
    try:
        quarantine.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(quarantine, 0o700)
        except OSError:
            pass
        destination = quarantine / f"{action_id}-{source.name}"
        if destination.exists():
            if _digest(destination) == expected_hash:
                return "succeeded", {
                    "verified": True,
                    "method": "quarantine_already_present",
                    "target": destination.name,
                    "sha256": expected_hash,
                    "quarantine_id": action_id,
                }
            return "failed", {"verified": False, "reason": "quarantine destination already exists"}
        fd, temporary_name = tempfile.mkstemp(prefix=f"{action_id}-", dir=quarantine)
        temporary = Path(temporary_name)
        digest = hashlib.sha256()
        with os.fdopen(fd, "wb") as output, source.open("rb") as input_file:
            opened_stat = os.fstat(input_file.fileno())
            if (opened_stat.st_dev, opened_stat.st_ino) != (source_stat.st_dev, source_stat.st_ino):
                raise OSError("source identity changed")
            for chunk in iter(lambda: input_file.read(HASH_CHUNK_BYTES), b""):
                output.write(chunk)
                digest.update(chunk)
            output.flush()
            os.fsync(output.fileno())
        if digest.hexdigest() != expected_hash:
            temporary.unlink(missing_ok=True)
            return "failed", {"verified": False, "reason": "file changed while being copied"}
        os.chmod(temporary, 0o600)
        os.replace(temporary, destination)
        final_source_stat = source.stat(follow_symlinks=False)
        if (final_source_stat.st_dev, final_source_stat.st_ino) != (source_stat.st_dev, source_stat.st_ino):
            return "failed", {"verified": False, "reason": "source path changed during quarantine"}
        if _digest(source) != expected_hash:
            return "failed", {"verified": False, "reason": "source changed during quarantine"}
        source.unlink()
        verified = not source.exists() and _digest(destination) == expected_hash
        if not verified:
            return "verification_failed", {"verified": False, "reason": "quarantine verification failed"}
        return "succeeded", {
            "verified": True,
            "method": "hash_verified_quarantine",
            "target": destination.name,
            "sha256": expected_hash,
            "quarantine_id": action_id,
        }
    except (OSError, shutil.Error):
        return "failed", {"verified": False, "reason": "quarantine operation failed safely"}


def execute_response_action(
    action_id: str, action_type: str, parameters: dict[str, Any], data_dir: str | os.PathLike[str]
) -> tuple[str, dict[str, Any]]:
    """Execute one allowlisted action. Unknown or malformed actions fail closed."""
    try:
        uuid.UUID(str(action_id))
    except (ValueError, TypeError, AttributeError):
        return "failed", {"verified": False, "reason": "invalid action identity"}
    if not isinstance(parameters, dict):
        return "failed", {"verified": False, "reason": "invalid action parameters"}
    if action_type == "terminate_process":
        expected = {"pid", "process_name", "process_create_time"}
        if set(parameters) != expected:
            return "failed", {"verified": False, "reason": "unsupported process action parameters"}
        return _process_result(str(action_id), parameters)
    if action_type == "quarantine_file":
        if set(parameters) != {"path", "sha256"}:
            return "failed", {"verified": False, "reason": "unsupported quarantine parameters"}
        return _quarantine_result(str(action_id), parameters, Path(data_dir))
    return "failed", {"verified": False, "reason": "action is not in the endpoint allowlist"}
