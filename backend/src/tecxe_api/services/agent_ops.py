"""Backend side of Phases 37, 38 and 44: tamper/silence alerts, uninstall tokens,
signed update manifests, and the agent policy document."""

from __future__ import annotations

import hashlib
import secrets
import uuid
from datetime import timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from tecxe_api.db.base import as_utc, utcnow
from tecxe_api.models import AgentPolicy, AgentUpdateManifest, Endpoint, Event, UninstallToken
from tecxe_api.services import jobs

DEFAULT_POLICY: dict[str, Any] = {
    "local_enforcement": {"enabled": False, "block_indicators": []},
    "fim_paths": None,
    "exclusions": {"process_names": [], "paths": []},
    "budgets": {"cpu_percent": 5.0, "memory_mb": 150.0},
    "yara_rules": "",
}
ENFORCEABLE = {"office_spawns_shell", "lolbin_download", "script_engine_encoded_command", "ioc_hash_match", "yara_match"}
MAX_YARA_SOURCE = 512 * 1024
_NS = uuid.UUID("6f1c2a52-7d0e-4c43-9a51-1f8f1d0c0e37")


def get_policy(db: Session) -> AgentPolicy:
    row = db.get(AgentPolicy, "default")
    if row is None:
        row = AgentPolicy(id="default", version=1, definition=dict(DEFAULT_POLICY))
        db.add(row)
        db.commit()
    return row


def validate_policy(definition: dict[str, Any]) -> dict[str, Any]:
    merged = {**DEFAULT_POLICY, **definition}
    local = merged.get("local_enforcement") or {}
    unknown = set(local.get("block_indicators") or []) - ENFORCEABLE
    if unknown:
        raise ValueError(f"indicators not allowed for local enforcement: {sorted(unknown)}")
    yara_rules = merged.get("yara_rules") or ""
    if not isinstance(yara_rules, str) or len(yara_rules) > MAX_YARA_SOURCE:
        raise ValueError("yara_rules must be YARA source text up to 512 KiB")
    if yara_rules.strip() and "rule " not in yara_rules:
        raise ValueError("yara_rules does not contain any YARA rule")
    budgets = merged.get("budgets") or {}
    if not 0.5 <= float(budgets.get("cpu_percent", 5)) <= 50 or not 32 <= float(budgets.get("memory_mb", 150)) <= 2048:
        raise ValueError("budgets out of range")
    return merged


def agent_policy_document(db: Session, endpoint: Endpoint | None = None) -> dict[str, Any]:
    row = get_policy(db)
    document: dict[str, Any] = {"version": row.version, **row.definition}
    if endpoint is not None:
        document["isolation"] = {
            "isolated": bool(getattr(endpoint, "isolated", False)),
            "reason": getattr(endpoint, "isolation_reason", None),
        }
        try:
            from tecxe_api.services.policy_profiles import resolve_for_endpoint

            resolved = resolve_for_endpoint(db, endpoint)
            if resolved.get("policy"):
                document["profile_policy"] = resolved["policy"]
                document["applied_profiles"] = resolved.get("profiles", [])
        except Exception:  # noqa: BLE001 - policy resolution must never break agent heartbeat
            pass
    return document


def _synthetic_event(db: Session, endpoint: Endpoint, event_type: str, payload: dict[str, Any], key: str) -> Event | None:
    event_id = str(uuid.uuid5(_NS, f"{endpoint.id}:{event_type}:{key}"))
    if db.scalar(select(Event.id).where(Event.endpoint_id == endpoint.id, Event.event_id == event_id)):
        return None
    now = utcnow()
    event = Event(
        event_id=event_id, endpoint_id=endpoint.id, schema_version="1.0", source="agent", category="agent",
        event_type=event_type, occurred_at=now, received_at=now, payload=payload,
        tenant_id=getattr(endpoint, "tenant_id", None) or "default",
    )
    db.add(event)
    db.commit()
    return event


def check_integrity(db: Session, endpoint: Endpoint, integrity: dict[str, Any]) -> bool:
    """Phase 37: raise one alert per distinct tamper state reported by the agent."""
    status = str((integrity or {}).get("status") or "ok")
    if status == "ok":
        return False
    from tecxe_api.services.detection_engine import process_ingested_events

    changed = sorted(str(f) for f in (integrity.get("changed_files") or []))[:20]
    key = f"{status}:{integrity.get('manifest_sha256', '')}:{','.join(changed)}"
    event = _synthetic_event(
        db, endpoint, "agent.integrity_violation",
        {"status": status, "changed_files": changed, "indicators": ["agent_tamper"]}, key,
    )
    if event is None:
        return False
    process_ingested_events(db, endpoint, [event])
    return True


def heartbeat_gap_check(db: Session, gap_minutes: int) -> int:
    """Phase 37: alert once per silence period for agents that stopped reporting."""
    from tecxe_api.services.detection_engine import process_ingested_events

    cutoff = utcnow() - timedelta(minutes=gap_minutes)
    raised = 0
    for endpoint in db.scalars(
        select(Endpoint).where(Endpoint.last_seen_at.is_not(None), Endpoint.last_seen_at < cutoff, Endpoint.status == "active")
    ).all():
        last = as_utc(endpoint.last_seen_at)
        event = _synthetic_event(
            db, endpoint, "agent.heartbeat_gap",
            {"last_seen_at": last.isoformat(), "gap_minutes": gap_minutes, "indicators": ["agent_silent"]},
            last.isoformat(),
        )
        if event is not None:
            process_ingested_events(db, endpoint, [event])
            raised += 1
    return raised


# ------------------------------------------------------------------ uninstall
def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def issue_uninstall_token(db: Session, endpoint: Endpoint, user_id: uuid.UUID | None, ttl_minutes: int = 60) -> str:
    token = secrets.token_urlsafe(24)
    db.add(UninstallToken(endpoint_id=endpoint.id, token_hash=_hash(token), created_by_id=user_id,
                          expires_at=utcnow() + timedelta(minutes=ttl_minutes)))
    db.commit()
    return token


def consume_uninstall_token(db: Session, endpoint: Endpoint, token: str) -> bool:
    row = db.scalar(select(UninstallToken).where(UninstallToken.token_hash == _hash(token)))
    if row is None or row.endpoint_id != endpoint.id or row.used_at is not None or as_utc(row.expires_at) <= utcnow():
        return False
    row.used_at = utcnow()
    db.commit()
    return True


# ------------------------------------------------------------------ updates
def active_manifest(db: Session) -> AgentUpdateManifest | None:
    return db.scalar(
        select(AgentUpdateManifest).where(AgentUpdateManifest.active.is_(True)).order_by(AgentUpdateManifest.created_at.desc()).limit(1)
    )


# ------------------------------------------------------------------ jobs
@jobs.register("agent.heartbeat_gap_check")
def _gap_job(db: Session, payload: dict) -> None:
    heartbeat_gap_check(db, int(payload.get("gap_minutes", 15)))
