"""Phase 38: signed agent auto-update.

Flow
1. The backend serves an update manifest: JSON with version, sha256, size,
   download URL, rollout percentage, and an Ed25519 signature over the
   canonical manifest body.
2. The agent verifies the signature against a public key it was installed
   with (`update_public_key` in config). No key means updates are disabled.
3. Rollout rings: a stable hash of device_id picks a bucket 0-99; the agent
   only updates when bucket < rollout_percent.
4. The package is downloaded, its size and sha256 checked, and staged in
   `<data_dir>/updates/` with a `pending.json` marker. The service wrapper
   installs the staged wheel on the next restart and keeps the previous wheel
   for rollback; if the new version fails its first heartbeat, the wrapper
   reinstalls the previous one (`rollback_candidate`).

Signature verification needs `cryptography` (optional extra `updates`).
"""

from __future__ import annotations

import base64
import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

MAX_PACKAGE_BYTES = 100 * 1024 * 1024
SIGNED_FIELDS = ("version", "sha256", "size", "url", "rollout_percent", "min_agent_version")


class UpdateError(Exception):
    pass


def canonical_body(manifest: dict[str, Any]) -> bytes:
    body = {k: manifest.get(k) for k in SIGNED_FIELDS}
    return json.dumps(body, sort_keys=True, separators=(",", ":")).encode()


def verify_signature(manifest: dict[str, Any], public_key_b64: str) -> None:
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError as exc:  # pragma: no cover - depends on install
        raise UpdateError("cryptography is not installed; updates disabled") from exc
    try:
        key = Ed25519PublicKey.from_public_bytes(base64.b64decode(public_key_b64))
        signature = base64.b64decode(str(manifest.get("signature", "")))
        key.verify(signature, canonical_body(manifest))
    except (InvalidSignature, ValueError) as exc:
        raise UpdateError("manifest signature is invalid") from exc


def rollout_bucket(device_id: str) -> int:
    return int(hashlib.sha256(device_id.encode()).hexdigest()[:8], 16) % 100


def _version_tuple(value: str) -> tuple[int, ...]:
    parts: list[int] = []
    for piece in str(value).split("."):
        digits = "".join(ch for ch in piece if ch.isdigit())
        parts.append(int(digits) if digits else 0)
    return tuple(parts)


def is_newer(candidate: str, current: str) -> bool:
    return _version_tuple(candidate) > _version_tuple(current)


@dataclass
class UpdateDecision:
    should_update: bool
    reason: str
    version: str = ""


def decide(manifest: dict[str, Any], *, current_version: str, device_id: str, public_key_b64: str) -> UpdateDecision:
    if not public_key_b64:
        return UpdateDecision(False, "updates disabled: no public key configured")
    verify_signature(manifest, public_key_b64)
    version = str(manifest.get("version", ""))
    if not is_newer(version, current_version):
        return UpdateDecision(False, "already up to date", version)
    minimum = str(manifest.get("min_agent_version") or "0")
    if _version_tuple(current_version) < _version_tuple(minimum):
        return UpdateDecision(False, f"requires agent >= {minimum}", version)
    percent = int(manifest.get("rollout_percent", 0))
    if rollout_bucket(device_id) >= max(0, min(100, percent)):
        return UpdateDecision(False, "not in rollout ring yet", version)
    return UpdateDecision(True, "update available", version)


def stage_package(manifest: dict[str, Any], package: bytes, data_dir: Path, current_version: str) -> Path:
    expected_size = int(manifest.get("size", -1))
    if len(package) > MAX_PACKAGE_BYTES or len(package) != expected_size:
        raise UpdateError("package size mismatch")
    if hashlib.sha256(package).hexdigest() != str(manifest.get("sha256", "")).lower():
        raise UpdateError("package hash mismatch")
    updates = data_dir / "updates"
    updates.mkdir(parents=True, exist_ok=True)
    version = str(manifest["version"])
    safe = "".join(ch for ch in version if ch.isalnum() or ch in ".-_")
    target = updates / f"tecxe_agent-{safe}.whl"
    target.write_bytes(package)
    marker = {
        "version": version,
        "path": str(target),
        "sha256": manifest["sha256"],
        "rollback_candidate": current_version,
    }
    (updates / "pending.json").write_text(json.dumps(marker), encoding="utf-8")
    return target


def check_and_stage(transport: Any, config: Any, data_dir: Path) -> UpdateDecision:
    """Fetch, verify, and stage an update. Never installs in-process."""
    key = getattr(config, "update_public_key", "")
    if not key:
        return UpdateDecision(False, "updates disabled: no public key configured")
    manifest = transport.get_update_manifest()
    if not manifest:
        return UpdateDecision(False, "no manifest published")
    decision = decide(
        manifest,
        current_version=config.agent_version,
        device_id=config.device_id or config.endpoint_id,
        public_key_b64=key,
    )
    if decision.should_update:
        package = transport.download(str(manifest["url"]), MAX_PACKAGE_BYTES)
        stage_package(manifest, package, data_dir, config.agent_version)
        decision.reason = "staged; installs on next service restart"
    return decision
