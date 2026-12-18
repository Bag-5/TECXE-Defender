"""Phase 37: agent self-protection.

- Hashes the agent's own Python files at startup (a "self manifest") and
  re-checks them periodically; any change is reported as tampering.
- Watches the config file for edits made outside the agent.
- Results go into every heartbeat (`integrity`), so the backend can alert on
  tampering, and on silence (missed heartbeats) independently.

This is tamper *evidence*, not tamper *proof*: an administrator on the host can
still stop the agent, which is why the backend also alerts on heartbeat gaps.
Cost: one hash pass over about 40 small files every few minutes.
"""

from __future__ import annotations

import hashlib
import os
import time
from pathlib import Path
from typing import Any

PACKAGE_DIR = Path(__file__).resolve().parent
CHECK_INTERVAL_SECONDS = 300.0


def _hash_file(path: Path) -> str | None:
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return None


def build_manifest(root: Path = PACKAGE_DIR) -> dict[str, str]:
    manifest: dict[str, str] = {}
    for path in sorted(root.rglob("*.py")):
        if "__pycache__" in path.parts:
            continue
        digest = _hash_file(path)
        if digest is not None:
            manifest[path.relative_to(root).as_posix()] = digest
    return manifest


def manifest_digest(manifest: dict[str, str]) -> str:
    joined = "\n".join(f"{k}:{v}" for k, v in sorted(manifest.items()))
    return hashlib.sha256(joined.encode()).hexdigest()


class IntegrityMonitor:
    def __init__(self, config_path: Path | None = None, root: Path = PACKAGE_DIR) -> None:
        self.root = root
        self.config_path = config_path
        self.baseline = build_manifest(root)
        self.baseline_digest = manifest_digest(self.baseline)
        self._config_sig = self._config_signature()
        self._last_check = 0.0
        self.tampered_files: list[str] = []
        self.config_changed_externally = False

    def _config_signature(self) -> tuple[int, float] | None:
        if self.config_path is None:
            return None
        try:
            st = os.stat(self.config_path)
            return (st.st_size, st.st_mtime)
        except OSError:
            return None

    def note_config_saved(self) -> None:
        """Call after the agent itself writes its config, so that is not flagged."""
        self._config_sig = self._config_signature()

    def check(self, force: bool = False) -> dict[str, Any]:
        now = time.monotonic()
        if force or now - self._last_check >= CHECK_INTERVAL_SECONDS:
            self._last_check = now
            current = build_manifest(self.root)
            changed = sorted(
                name
                for name in set(self.baseline) | set(current)
                if self.baseline.get(name) != current.get(name)
            )
            self.tampered_files = changed[:20]
            sig = self._config_signature()
            if sig != self._config_sig:
                self.config_changed_externally = True
        return self.status()

    def status(self) -> dict[str, Any]:
        state = "ok"
        if self.tampered_files:
            state = "tampered"
        elif self.config_changed_externally:
            state = "config_changed"
        return {
            "status": state,
            "manifest_sha256": self.baseline_digest,
            "changed_files": list(self.tampered_files),
        }
