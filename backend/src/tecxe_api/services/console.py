"""Phase 62: live response console with a fixed read-only command allowlist.

No free-form shell. Analysts choose a command name and typed arguments; the
agent executes only these handlers. Every session and command is recorded.
"""

from __future__ import annotations

import hashlib
import uuid
from datetime import timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from tecxe_api.core.config import Settings
from tecxe_api.core.errors import BadRequestError, ConflictError, NotFoundError
from tecxe_api.db.base import as_utc, utcnow
from tecxe_api.models import ConsoleCommand, ConsoleSession, Endpoint, User
from tecxe_api.services.audit import record_audit
from tecxe_api.services.tenancy import ensure_tenant

MAX_OUTPUT_CHARS = 256 * 1024
MAX_LEASED_COMMANDS = 10

COMMAND_SPECS: dict[str, dict[str, Any]] = {
    "process_list": {
        "description": "List running processes with PID, PPID, name and command line.",
        "args": {},
    },
    "connections": {
        "description": "List active network connections.",
        "args": {"state": {"type": "str", "required": False, "choices": ["all", "listening", "established"]}},
    },
    "file_hash": {
        "description": "Compute the SHA-256 of a single local file (read-only).",
        "args": {"path": {"type": "str", "required": True, "max": 400}},
    },
    "autoruns": {
        "description": "List common persistence/autostart entries.",
        "args": {},
    },
}


def validate_command(command: str, args: dict[str, Any]) -> dict[str, Any]:
    spec = COMMAND_SPECS.get(command)
    if spec is None:
        raise BadRequestError(
            "Command is not in the read-only console allowlist.",
            details={"allowed_commands": sorted(COMMAND_SPECS)},
        )
    if not isinstance(args, dict):
        raise BadRequestError("Command arguments must be an object.")
    unknown = sorted(set(args) - set(spec["args"]))
    if unknown:
        raise BadRequestError("Unsupported command arguments.", details={"unsupported": unknown})
    clean: dict[str, Any] = {}
    for name, arg_spec in spec["args"].items():
        value = args.get(name)
        if value in (None, ""):
            if arg_spec.get("required"):
                raise BadRequestError(f"Command '{command}' requires argument '{name}'.")
            continue
        if arg_spec["type"] == "str":
            if not isinstance(value, str) or len(value) > arg_spec.get("max", 200):
                raise BadRequestError(f"Argument '{name}' must be a bounded string.")
            if "\x00" in value or "\n" in value:
                raise BadRequestError(f"Argument '{name}' contains an invalid character.")
            choices = arg_spec.get("choices")
            if choices and value not in choices:
                raise BadRequestError(f"Argument '{name}' must be one of {choices}.")
            clean[name] = value
    return clean


def create_session(
    db: Session, *, tenant_id: str, actor: User, endpoint_id: uuid.UUID, reason: str, ip_address: str | None
) -> ConsoleSession:
    endpoint = db.get(Endpoint, endpoint_id)
    if endpoint is None or endpoint.tenant_id != tenant_id:
        raise NotFoundError("Endpoint was not found.")
    if endpoint.status != "active":
        raise BadRequestError("Cannot open a console session to a revoked endpoint.")
    if not reason.strip():
        raise BadRequestError("A reason is required to open a live console session.")
    session = ConsoleSession(
        tenant_id=tenant_id,
        endpoint_id=endpoint.id,
        analyst_id=actor.id,
        status="open",
        reason=reason.strip()[:1000],
    )
    db.add(session)
    db.flush()
    record_audit(
        db,
        actor_type="user",
        actor_id=str(actor.id),
        action="console.session_opened",
        target_type="console_session",
        target_id=str(session.id),
        ip_address=ip_address,
        details={"endpoint_id": str(endpoint.id), "reason": session.reason},
        user_id=actor.id,
        tenant_id=tenant_id,
    )
    db.commit()
    db.refresh(session)
    return session


def close_session(
    db: Session, *, session: ConsoleSession, actor: User, ip_address: str | None
) -> ConsoleSession:
    if session.status == "closed":
        return session
    session.status = "closed"
    session.closed_at = utcnow()
    record_audit(
        db,
        actor_type="user",
        actor_id=str(actor.id),
        action="console.session_closed",
        target_type="console_session",
        target_id=str(session.id),
        ip_address=ip_address,
        user_id=actor.id,
        tenant_id=session.tenant_id,
    )
    db.commit()
    db.refresh(session)
    return session


def issue_command(
    db: Session,
    *,
    session: ConsoleSession,
    actor: User,
    command: str,
    args: dict[str, Any],
    settings: Settings,
    ip_address: str | None,
) -> ConsoleCommand:
    if session.status != "open":
        raise ConflictError("Console session is closed.")
    endpoint = db.get(Endpoint, session.endpoint_id)
    if endpoint is None or endpoint.status != "active":
        raise ConflictError("Endpoint is not active.")
    clean_args = validate_command(command, args)
    now = utcnow()
    row = ConsoleCommand(
        tenant_id=session.tenant_id,
        session_id=session.id,
        endpoint_id=session.endpoint_id,
        command=command,
        args=clean_args,
        status="queued",
        issued_by_id=actor.id,
        issued_at=now,
        expires_at=now + timedelta(seconds=settings.console_command_ttl_seconds),
    )
    db.add(row)
    db.flush()
    record_audit(
        db,
        actor_type="user",
        actor_id=str(actor.id),
        action="console.command_issued",
        target_type="console_command",
        target_id=str(row.id),
        ip_address=ip_address,
        details={"session_id": str(session.id), "command": command, "args": clean_args},
        user_id=actor.id,
        tenant_id=session.tenant_id,
    )
    db.commit()
    db.refresh(row)
    return row


def lease_commands(db: Session, endpoint: Endpoint) -> list[ConsoleCommand]:
    now = utcnow()
    expired = db.scalars(
        select(ConsoleCommand).where(
            ConsoleCommand.endpoint_id == endpoint.id,
            ConsoleCommand.status == "queued",
            ConsoleCommand.expires_at.is_not(None),
            ConsoleCommand.expires_at <= now,
        )
    ).all()
    for row in expired:
        row.status = "expired"
        row.completed_at = now
        row.error = "command expired before dispatch"
    leased = db.scalars(
        select(ConsoleCommand)
        .where(
            ConsoleCommand.endpoint_id == endpoint.id,
            ConsoleCommand.status == "queued",
            (ConsoleCommand.expires_at.is_(None)) | (ConsoleCommand.expires_at > now),
        )
        .order_by(ConsoleCommand.issued_at.asc())
        .limit(MAX_LEASED_COMMANDS)
        .with_for_update(skip_locked=True)
    ).all()
    for row in leased:
        row.status = "dispatched"
        row.dispatched_at = now
        record_audit(
            db,
            actor_type="agent",
            actor_id=str(endpoint.id),
            action="console.command_dispatched",
            target_type="console_command",
            target_id=str(row.id),
            details={"command": row.command},
            tenant_id=row.tenant_id,
        )
    db.commit()
    return list(leased)


def record_command_result(
    db: Session,
    *,
    endpoint: Endpoint,
    command_id: uuid.UUID,
    status: str,
    output: str | None,
    error: str | None,
) -> ConsoleCommand:
    row = db.scalar(select(ConsoleCommand).where(ConsoleCommand.id == command_id).with_for_update())
    if row is None or row.endpoint_id != endpoint.id:
        raise NotFoundError("Console command was not found.")
    if row.status in ("succeeded", "failed", "expired"):
        return row
    now = utcnow()
    if row.status != "dispatched":
        raise ConflictError("Console command was not dispatched.")
    final_status = "succeeded" if status == "succeeded" else "failed"
    text = (output or "")[:MAX_OUTPUT_CHARS]
    row.status = final_status
    row.output = text
    row.output_sha256 = hashlib.sha256(text.encode("utf-8")).hexdigest() if output is not None else None
    row.error = (error or "")[:2000] or None
    row.completed_at = now
    record_audit(
        db,
        actor_type="agent",
        actor_id=str(endpoint.id),
        action=f"console.command_{final_status}",
        target_type="console_command",
        target_id=str(row.id),
        details={"command": row.command, "output_sha256": row.output_sha256},
        tenant_id=row.tenant_id,
    )
    db.commit()
    db.refresh(row)
    return row


def session_for_tenant(db: Session, session_id: uuid.UUID, tenant_id: str) -> ConsoleSession:
    session = db.get(ConsoleSession, session_id)
    return ensure_tenant(session, tenant_id, "Console session")
