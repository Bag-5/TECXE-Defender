"""Phase 44: cached policy and offline local enforcement.

- The agent fetches its policy from the backend (`GET /api/v1/agent/policy`) and
  caches it at `<data_dir>/policy.json`, so it keeps working offline with the
  last-known policy. Events already queue in the SQLite outbox while offline.
- Local enforcement is OFF unless the policy says `local_enforcement.enabled`.
  Even then it only acts on process indicators in `block_indicators`, only
  terminates the exact process (identity rechecked by the constrained
  executor), and journals the action so it syncs as an event on reconnect.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

DEFAULT_POLICY: dict[str, Any] = {
    "version": 0,
    "local_enforcement": {"enabled": False, "block_indicators": []},
    "fim_paths": None,
    "exclusions": {"process_names": [], "paths": []},
    "budgets": {"cpu_percent": 5.0, "memory_mb": 150.0},
    "yara_rules": "",
}

# Indicators that may ever be enforced locally: high-confidence, low false-positive.
ENFORCEABLE_INDICATORS = frozenset(
    {"office_spawns_shell", "lolbin_download", "script_engine_encoded_command", "ioc_hash_match", "yara_match"}
)


class PolicyStore:
    def __init__(self, data_dir: Path) -> None:
        self.path = Path(data_dir) / "policy.json"
        self.policy: dict[str, Any] = self._load()

    def _load(self) -> dict[str, Any]:
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return {**DEFAULT_POLICY, **data}
        except (OSError, ValueError):
            pass
        return dict(DEFAULT_POLICY)

    def update(self, policy: dict[str, Any]) -> bool:
        if not isinstance(policy, dict):
            return False
        if int(policy.get("version", 0)) <= int(self.policy.get("version", 0)) and self.path.exists():
            return False
        self.policy = {**DEFAULT_POLICY, **policy}
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(json.dumps(self.policy), encoding="utf-8")
            os.replace(tmp, self.path)
        except OSError:
            pass
        return True

    @property
    def version(self) -> int:
        return int(self.policy.get("version", 0))

    def is_excluded(self, payload: dict[str, Any]) -> bool:
        excl = self.policy.get("exclusions") or {}
        name = str(payload.get("name", "")).lower()
        path = str(payload.get("exe") or payload.get("path") or "").lower()
        if name and name in {n.lower() for n in excl.get("process_names", [])}:
            return True
        return any(path.startswith(p.lower()) for p in excl.get("paths", []) if p)

    def enforcement_decision(self, event: dict[str, Any]) -> str | None:
        """Return the indicator that justifies a local block, or None."""
        local = self.policy.get("local_enforcement") or {}
        if not local.get("enabled") or event.get("event_type") != "process.started":
            return None
        payload = event.get("payload") or {}
        if self.is_excluded(payload):
            return None
        allowed = set(local.get("block_indicators") or []) & ENFORCEABLE_INDICATORS
        for indicator in payload.get("indicators") or []:
            if indicator in allowed:
                return str(indicator)
        return None
