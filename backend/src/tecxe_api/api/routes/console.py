"""Phase 62: read-only live response console routes."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from tecxe_api.api.deps import client_ip, get_db, require_permission
from tecxe_api.models import ConsoleCommand, ConsoleSession, User
from tecxe_api.schemas.enterprise import ConsoleCommandCreate, ConsoleSessionCreate
from tecxe_api.services import console as console_service
from tecxe_api.services.tenancy import ensure_tenant, scoped, tenant_of

router = APIRouter(tags=["console"])


def _session_out(row: ConsoleSession) -> dict:
    return {
        "id": str(row.id),
        "tenant_id": row.tenant_id,
        "endpoint_id": str(row.endpoint_id),
        "analyst_id": str(row.analyst_id) if row.analyst_id else None,
        "status": row.status,
        "reason": row.reason,
        "created_at": row.created_at.isoformat() if row.created_at else None,
        "closed_at": row.closed_at.isoformat() if row.closed_at else None,
    }


def _command_out(row: ConsoleCommand) -> dict:
    return {
        "id": str(row.id),
        "session_id": str(row.session_id),
        "endpoint_id": str(row.endpoint_id),
        "command": row.command,
        "args": row.args,
        "status": row.status,
        "output": row.output,
        "output_sha256": row.output_sha256,
        "error": row.error,
        "issued_by_id": str(row.issued_by_id) if row.issued_by_id else None,
        "issued_at": row.issued_at.isoformat() if row.issued_at else None,
        "dispatched_at": row.dispatched_at.isoformat() if row.dispatched_at else None,
        "completed_at": row.completed_at.isoformat() if row.completed_at else None,
        "expires_at": row.expires_at.isoformat() if row.expires_at else None,
    }


@router.get("/console/commands")
def list_console_commands(
    _: User = Depends(require_permission("console:read")),
) -> dict:
    return {"commands": console_service.COMMAND_SPECS, "max_output_chars": console_service.MAX_OUTPUT_CHARS}


@router.get("/console/sessions")
def list_sessions(
    actor: User = Depends(require_permission("console:read")),
    db: Session = Depends(get_db),
    limit: int = Query(default=100, ge=1, le=500),
) -> list[dict]:
    tenant_id = tenant_of(actor)
    rows = db.scalars(
        scoped(select(ConsoleSession), ConsoleSession, tenant_id)
        .order_by(ConsoleSession.created_at.desc())
        .limit(limit)
    ).all()
    return [_session_out(r) for r in rows]


@router.post("/console/sessions", status_code=201)
def create_console_session(
    payload: ConsoleSessionCreate,
    request: Request,
    actor: User = Depends(require_permission("console:write")),
    db: Session = Depends(get_db),
) -> dict:
    row = console_service.create_session(
        db,
        tenant_id=tenant_of(actor),
        actor=actor,
        endpoint_id=payload.endpoint_id,
        reason=payload.reason,
        ip_address=client_ip(request),
    )
    return _session_out(row)


def _session_for(db: Session, session_id: uuid.UUID, tenant_id: str) -> ConsoleSession:
    return console_service.session_for_tenant(db, session_id, tenant_id)


@router.get("/console/sessions/{session_id}")
def get_console_session(
    session_id: uuid.UUID,
    actor: User = Depends(require_permission("console:read")),
    db: Session = Depends(get_db),
) -> dict:
    tenant_id = tenant_of(actor)
    session = _session_for(db, session_id, tenant_id)
    commands = db.scalars(
        scoped(select(ConsoleCommand), ConsoleCommand, tenant_id)
        .where(ConsoleCommand.session_id == session.id)
        .order_by(ConsoleCommand.issued_at.asc())
    ).all()
    out = _session_out(session)
    out["commands"] = [_command_out(c) for c in commands]
    return out


@router.post("/console/sessions/{session_id}/close")
def close_console_session(
    session_id: uuid.UUID,
    request: Request,
    actor: User = Depends(require_permission("console:write")),
    db: Session = Depends(get_db),
) -> dict:
    tenant_id = tenant_of(actor)
    session = _session_for(db, session_id, tenant_id)
    row = console_service.close_session(db, session=session, actor=actor, ip_address=client_ip(request))
    return _session_out(row)


@router.post("/console/sessions/{session_id}/commands", status_code=201)
def issue_console_command(
    session_id: uuid.UUID,
    payload: ConsoleCommandCreate,
    request: Request,
    actor: User = Depends(require_permission("console:write")),
    db: Session = Depends(get_db),
) -> dict:
    tenant_id = tenant_of(actor)
    session = _session_for(db, session_id, tenant_id)
    row = console_service.issue_command(
        db,
        session=session,
        actor=actor,
        command=payload.command,
        args=payload.args,
        settings=request.app.state.settings,
        ip_address=client_ip(request),
    )
    return _command_out(row)


@router.get("/console/sessions/{session_id}/commands")
def list_console_commands_for_session(
    session_id: uuid.UUID,
    actor: User = Depends(require_permission("console:read")),
    db: Session = Depends(get_db),
) -> list[dict]:
    tenant_id = tenant_of(actor)
    session = _session_for(db, session_id, tenant_id)
    rows = db.scalars(
        select(ConsoleCommand)
        .where(ConsoleCommand.session_id == session.id)
        .order_by(ConsoleCommand.issued_at.asc())
    ).all()
    return [_command_out(r) for r in rows]


@router.get("/console/commands/{command_id}")
def get_console_command(
    command_id: uuid.UUID,
    actor: User = Depends(require_permission("console:read")),
    db: Session = Depends(get_db),
) -> dict:
    tenant_id = tenant_of(actor)
    row = db.get(ConsoleCommand, command_id)
    ensure_tenant(row, tenant_id, "Console command")
    return _command_out(row)
