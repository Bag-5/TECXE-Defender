"""Agent configuration persisted as JSON in the per-user data directory."""

from __future__ import annotations

import json
import os
import tempfile
from dataclasses import asdict, dataclass, field, fields
from pathlib import Path
from typing import Any

from . import __version__
from .secure_store import protect_secret, unprotect_secret

DATA_DIR_ENV = "TECXE_AGENT_DATA_DIR"
CONFIG_FILENAME = "agent.json"
APP_DIR_NAME = "TECXE-Defender"

MIN_INTERVAL_SECONDS = 0.1
MAX_QUEUE_EVENTS = 1_000_000
MAX_QUEUE_BYTES = 5_000_000_000
MAX_QUEUE_AGE_HOURS = 24 * 365


def resolve_data_dir(data_dir: str | os.PathLike[str] | None = None) -> Path:
    """Resolve the agent data directory.

    Precedence: explicit argument, ``TECXE_AGENT_DATA_DIR`` env var,
    ``%LOCALAPPDATA%\\TECXE-Defender``. On non-Windows falls back to
    ``~/.local/share/TECXE-Defender``.
    """
    if data_dir is not None:
        return Path(data_dir).expanduser()
    env_dir = os.environ.get(DATA_DIR_ENV)
    if env_dir:
        return Path(env_dir).expanduser()
    local_app_data = os.environ.get("LOCALAPPDATA")
    if local_app_data:
        return Path(local_app_data) / APP_DIR_NAME
    return Path.home() / ".local" / "share" / APP_DIR_NAME


def default_file_watch_paths() -> list[str]:
    paths: list[str] = []
    temp = os.environ.get("TEMP") or tempfile.gettempdir()
    paths.append(temp)
    appdata = os.environ.get("APPDATA")
    if appdata:
        paths.append(
            os.path.join(appdata, "Microsoft", "Windows", "Start Menu", "Programs", "Startup")
        )
    system_root = os.environ.get("SystemRoot", r"C:\Windows")
    paths.append(os.path.join(system_root, "System32", "drivers", "etc"))
    # Preserve order, drop duplicates (case-insensitive on Windows paths).
    seen: set[str] = set()
    unique: list[str] = []
    for p in paths:
        key = os.path.normcase(os.path.normpath(p))
        if key not in seen:
            seen.add(key)
            unique.append(p)
    return unique


@dataclass
class AgentConfig:
    server_url: str = "http://127.0.0.1:8000"
    endpoint_id: str = ""
    credential_blob: str = ""
    hostname: str = ""
    device_id: str = ""
    agent_version: str = __version__

    process_interval_seconds: float = 2.0
    file_interval_seconds: float = 5.0
    network_interval_seconds: float = 5.0
    system_interval_seconds: float = 15.0
    heartbeat_interval_seconds: float = 30.0
    sync_interval_seconds: float = 5.0

    file_watch_paths: list[str] = field(default_factory=default_file_watch_paths)

    queue_max_events: int = 10_000
    queue_max_age_hours: float = 72.0
    queue_max_bytes: int = 50_000_000

    verify_tls: bool = True

    # Phase 38: base64 Ed25519 public key for signed updates ("" disables updates).
    update_public_key: str = ""
    # Phase 42: critical-file monitoring paths (None = platform defaults).
    fim_paths: list[str] | None = None
    # Phase 43: self resource budgets.
    cpu_budget_percent: float = 5.0
    memory_budget_mb: float = 150.0

    # ---- credential helpers (never serialized in the clear, never logged) ----
    def set_credential(self, secret: str) -> None:
        self.credential_blob = protect_secret(secret) if secret else ""

    def get_credential(self) -> str:
        if not self.credential_blob:
            return ""
        return unprotect_secret(self.credential_blob)

    @property
    def is_enrolled(self) -> bool:
        return bool(self.endpoint_id and self.credential_blob)

    def masked_endpoint_id(self) -> str:
        if not self.endpoint_id:
            return "(none)"
        if len(self.endpoint_id) <= 8:
            return self.endpoint_id[:2] + "..."
        return f"{self.endpoint_id[:8]}...{self.endpoint_id[-4:]}"

    def normalize(self) -> "AgentConfig":
        self.server_url = (self.server_url or "http://127.0.0.1:8000").strip().rstrip("/")
        for attr in (
            "process_interval_seconds",
            "file_interval_seconds",
            "network_interval_seconds",
            "system_interval_seconds",
            "heartbeat_interval_seconds",
            "sync_interval_seconds",
        ):
            try:
                value = float(getattr(self, attr))
            except (TypeError, ValueError):
                value = 1.0
            setattr(self, attr, max(MIN_INTERVAL_SECONDS, value))
        try:
            self.queue_max_events = int(self.queue_max_events)
        except (TypeError, ValueError):
            self.queue_max_events = 10_000
        self.queue_max_events = max(1, min(MAX_QUEUE_EVENTS, self.queue_max_events))
        try:
            self.queue_max_bytes = int(self.queue_max_bytes)
        except (TypeError, ValueError):
            self.queue_max_bytes = 50_000_000
        self.queue_max_bytes = max(1024, min(MAX_QUEUE_BYTES, self.queue_max_bytes))
        try:
            self.queue_max_age_hours = float(self.queue_max_age_hours)
        except (TypeError, ValueError):
            self.queue_max_age_hours = 72.0
        self.queue_max_age_hours = max(0.01, min(MAX_QUEUE_AGE_HOURS, self.queue_max_age_hours))
        if not isinstance(self.file_watch_paths, list):
            self.file_watch_paths = default_file_watch_paths()
        self.file_watch_paths = [str(p) for p in self.file_watch_paths if str(p).strip()]
        self.verify_tls = bool(self.verify_tls)
        return self

    def scale_intervals(self, factor: float) -> "AgentConfig":
        factor = max(MIN_INTERVAL_SECONDS, float(factor))
        for attr in (
            "process_interval_seconds",
            "file_interval_seconds",
            "network_interval_seconds",
            "system_interval_seconds",
            "heartbeat_interval_seconds",
            "sync_interval_seconds",
        ):
            setattr(self, attr, max(MIN_INTERVAL_SECONDS, float(getattr(self, attr)) * factor))
        return self

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "AgentConfig":
        allowed = {f.name for f in fields(cls)}
        filtered = {k: v for k, v in (data or {}).items() if k in allowed}
        config = cls(**filtered)
        return config.normalize()

    @classmethod
    def config_path(cls, data_dir: str | os.PathLike[str] | None = None) -> Path:
        return resolve_data_dir(data_dir) / CONFIG_FILENAME

    @classmethod
    def load(cls, data_dir: str | os.PathLike[str] | None = None) -> "AgentConfig":
        path = cls.config_path(data_dir)
        try:
            raw = path.read_text(encoding="utf-8")
        except FileNotFoundError:
            return cls().normalize()
        except OSError:
            return cls().normalize()
        try:
            data = json.loads(raw)
        except (ValueError, TypeError):
            return cls().normalize()
        if not isinstance(data, dict):
            return cls().normalize()
        return cls.from_dict(data)

    def save(self, data_dir: str | os.PathLike[str] | None = None) -> Path:
        self.normalize()
        path = self.config_path(data_dir)
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(self.to_dict(), indent=2, sort_keys=True)
        tmp = path.with_suffix(path.suffix + ".tmp")
        tmp.write_text(payload, encoding="utf-8")
        os.replace(tmp, path)
        _restrict_permissions(path)
        return path


def _restrict_permissions(path: Path) -> None:
    """Best-effort restriction to the current user. Never raises."""
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
