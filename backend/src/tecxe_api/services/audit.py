"""Audit trail helper."""

from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from tecxe_api.models import AuditLog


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
) -> AuditLog:
    entry = AuditLog(
        actor_type=actor_type,
        actor_id=actor_id,
        action=action,
        target_type=target_type,
        target_id=target_id,
        ip_address=ip_address,
        details=details or {},
        user_id=user_id,
    )
    session.add(entry)
    return entry
