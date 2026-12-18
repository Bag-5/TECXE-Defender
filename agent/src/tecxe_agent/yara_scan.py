"""Phase 46: YARA scanning of newly started executables.

- Rules come from the server policy (`yara_rules`, YARA source text). The policy
  travels over the agent's authenticated TLS channel and is versioned.
- Scanning needs the optional `yara-python` package (`pip install tecxe-agent[yara]`).
  Without it the scanner reports `unavailable` and nothing else changes.
- Bounded: files over MAX_SCAN_BYTES are skipped, each scan has a timeout,
  and results are cached by (path, size, mtime) so a binary is scanned once.
"""

from __future__ import annotations

import hashlib
import os
from collections import OrderedDict
from typing import Any

MAX_SCAN_BYTES = 30 * 1024 * 1024
SCAN_TIMEOUT_SECONDS = 10
CACHE_SIZE = 4096


class YaraScanner:
    def __init__(self) -> None:
        try:
            import yara  # type: ignore[import-not-found]
        except ImportError:
            yara = None
        self._yara = yara
        self._rules: Any = None
        self._rules_hash = ""
        self._cache: OrderedDict[tuple[str, int, float], list[str]] = OrderedDict()
        self.error = "" if yara else "yara-python not installed"

    @property
    def available(self) -> bool:
        return self._yara is not None

    @property
    def active(self) -> bool:
        return self._rules is not None

    def load(self, source: str | None) -> bool:
        """Compile rules when the source changes. Returns True if rules are active."""
        if not self.available:
            return False
        source = source or ""
        digest = hashlib.sha256(source.encode()).hexdigest()
        if digest == self._rules_hash:
            return self.active
        self._rules_hash = digest
        self._cache.clear()
        if not source.strip():
            self._rules = None
            return False
        try:
            self._rules = self._yara.compile(source=source)
            self.error = ""
        except Exception as exc:  # yara.SyntaxError and friends
            self._rules = None
            self.error = f"rule compile failed: {type(exc).__name__}"
        return self.active

    def scan_file(self, path: str) -> list[str]:
        if not self.active or not path:
            return []
        try:
            st = os.stat(path)
        except OSError:
            return []
        if st.st_size > MAX_SCAN_BYTES:
            return []
        key = (path, st.st_size, st.st_mtime)
        if key in self._cache:
            self._cache.move_to_end(key)
            return self._cache[key]
        try:
            matches = [str(m.rule) for m in self._rules.match(path, timeout=SCAN_TIMEOUT_SECONDS)][:10]
        except Exception:
            matches = []
        self._cache[key] = matches
        if len(self._cache) > CACHE_SIZE:
            self._cache.popitem(last=False)
        return matches

    def annotate(self, envelope: dict[str, Any]) -> None:
        """Add `yara_matches` and the `yara_match` indicator to process events."""
        if not self.active or envelope.get("event_type") not in ("process.started", "file.created", "file.modified"):
            return
        payload = envelope.get("payload") or {}
        path = str(payload.get("exe") or payload.get("path") or "")
        matches = self.scan_file(path)
        if not matches:
            return
        payload["yara_matches"] = matches
        indicators = list(payload.get("indicators") or [])
        if "yara_match" not in indicators:
            indicators.append("yara_match")
        payload["indicators"] = indicators

    def status(self) -> str:
        if not self.available:
            return "unavailable"
        return "ok" if self.active else ("degraded" if self.error else "disabled")
