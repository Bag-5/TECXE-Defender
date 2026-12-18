"""Audit trail helper with Phase 78 tamper-evident hash chain.

Each audit entry stores ``prev_hash`` (the previous entry's ``entry_hash`` for
the same tenant) and ``entry_hash`` = SHA-256 over a canonical JSON payload of
the entry fields plus ``prev_hash``. Any edit or deletion breaks the chain and
is reported by :func:`verify_audit_chain`.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from tecxe_api.db.base import as_utc, utcnow
from tecxe_api.models import AuditLog, User

GENESIS_HASH = "0" * 64


def _canonical(payload: dict[str, Any]) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)


def compute_entry_hash(
    *,
    prev_hash: str,
    tenant_id: str,
    actor_type: str,
    actor_id: str | None,
    action: str,
    target_type: str | None,
    target_id: str | None,
    ip_address: str | None,
    details: dict[str, Any],
    created_at: Any,
) -> str:
    payload = {
        "prev_hash": prev_hash,
        "tenant_id": tenant_id,
        "actor_type": actor_type,
        "actor_id": actor_id,
        "action": action,
        "target_type": target_type,
        "target_id": target_id,
        "ip_address": ip_address,
        "details": details,
        "created_at": as_utc(created_at).isoformat(),
    }
    return hashlib.sha256(_canonical(payload).encode("utf-8")).hexdigest()


def _resolve_tenant(session: Session, tenant_id: str | None, user_id: Any) -> str:
    if tenant_id:
        return tenant_id
    if user_id is not None:
        try:
            user = session.get(User, user_id)
        except Exception:  # pragma: no cover - defensive when user_id is malformed
            user = None
        if user is not None and user.tenant_id:
            return user.tenant_id
    return "default"


def _last_entry(session: Session, tenant_id: str) -> AuditLog | None:
    candidates: list[AuditLog] = []
    stored = session.scalar(
        select(AuditLog)
        .where(AuditLog.tenant_id == tenant_id, AuditLog.entry_hash.is_not(None))
        .order_by(AuditLog.created_at.desc(), AuditLog.id.desc())
        .limit(1)
    )
    if stored is not None:
        candidates.append(stored)
    # The app session uses autoflush=False; pending entries in the same transaction
    # must still extend the chain or concurrent writes fork from the same prev_hash.
    for pending in session.new:
        if (
            isinstance(pending, AuditLog)
            and pending.tenant_id == tenant_id
            and pending.entry_hash is not None
        ):
            candidates.append(pending)
    if not candidates:
        return None
    return max(candidates, key=lambda row: (as_utc(row.created_at), str(row.id)))


def record_audit(
    session: Session,
    *,
    actor_type: str,
    actor_id: str | None,
    action: str,
    target_type: str | None = None,
    target_id: str | None = None,
    ip_address: str | None = None,
    details: dict[str, Any] | None = None,
    user_id: Any = None,
    tenant_id: str | None = None,
) -> AuditLog:
    resolved_tenant = _resolve_tenant(session, tenant_id, user_id)
    entry_details = details or {}
    last = _last_entry(session, resolved_tenant)
    prev_hash = last.entry_hash if last is not None else GENESIS_HASH
    now = utcnow()
    if last is not None:
        last_at = as_utc(last.created_at)
        if now <= last_at:
            now = last_at + timedelta(microseconds=1)
    entry_hash = compute_entry_hash(
        prev_hash=prev_hash or GENESIS_HASH,
        tenant_id=resolved_tenant,
        actor_type=actor_type,
        actor_id=actor_id,
        action=action,
        target_type=target_type,
        target_id=target_id,
        ip_address=ip_address,
        details=entry_details,
        created_at=now,
    )
    entry = AuditLog(
        actor_type=actor_type,
        actor_id=actor_id,
        action=action,
        target_type=target_type,
        target_id=target_id,
        ip_address=ip_address,
        details=entry_details,
        user_id=user_id,
        tenant_id=resolved_tenant,
        prev_hash=prev_hash,
        entry_hash=entry_hash,
        created_at=now,
    )
    session.add(entry)
    return entry


def verify_audit_chain(
    session: Session, tenant_id: str = "default", *, limit: int = 100_000
) -> dict[str, Any]:
    """Walk the tenant's audit chain and report the first broken link, if any."""
    rows = session.scalars(
        select(AuditLog)
        .where(AuditLog.tenant_id == tenant_id, AuditLog.entry_hash.is_not(None))
        .order_by(AuditLog.created_at.asc(), AuditLog.id.asc())
        .limit(limit)
    ).all()
    expected_prev = GENESIS_HASH
    for index, row in enumerate(rows):
        if row.prev_hash != expected_prev:
            return {
                "ok": False,
                "tenant_id": tenant_id,
                "checked": index,
                "broken_at": str(row.id),
                "reason": "prev_hash_mismatch",
                "last_hash": expected_prev if index else None,
            }
        recomputed = compute_entry_hash(
            prev_hash=row.prev_hash or "",
            tenant_id=row.tenant_id,
            actor_type=row.actor_type,
            actor_id=row.actor_id,
            action=row.action,
            target_type=row.target_type,
            target_id=row.target_id,
            ip_address=row.ip_address,
            details=dict(row.details or {}),
            created_at=row.created_at,
        )
        if recomputed != row.entry_hash:
            return {
                "ok": False,
                "tenant_id": tenant_id,
                "checked": index,
                "broken_at": str(row.id),
                "reason": "entry_hash_mismatch",
                "last_hash": expected_prev if index else None,
            }
        expected_prev = row.entry_hash or ""
    return {
        "ok": True,
        "tenant_id": tenant_id,
        "checked": len(rows),
        "broken_at": None,
        "reason": None,
        "last_hash": expected_prev if rows else None,
    }


def new_chain_id() -> str:
    return str(uuid.uuid4())
