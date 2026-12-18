"""Phase 67: SOAR playbook routes (CRUD, versioning, dry-run, approval)."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from tecxe_api.api.deps import client_ip, get_db, require_permission
from tecxe_api.models import Playbook, PlaybookRun, PlaybookVersion, User
from tecxe_api.schemas.enterprise import (
    PlaybookCreate,
    PlaybookRunCreate,
    PlaybookStatusUpdate,
    PlaybookUpdate,
)
from tecxe_api.services import playbooks
from tecxe_api.services.tenancy import ensure_tenant, scoped, tenant_of

router = APIRouter(tags=["playbooks"])


def _playbook_out(row: Playbook, *, include_definition: bool = False) -> dict:
    out = {
        "id": str(row.id),
        "tenant_id": row.tenant_id,
        "name": row.name,
        "description": row.description,
        "status": row.status,
        "current_version": row.current_version,
        "trigger": row.trigger,
        "created_by_id": str(row.created_by_id) if row.created_by_id else None,
        "created_at": row.created_at.isoformat() if row.created_at else None,
        "updated_at": row.updated_at.isoformat() if row.updated_at else None,
    }
    if include_definition:
        out["definition"] = row.definition
    return out


def _run_out(row: PlaybookRun) -> dict:
    return {
        "id": str(row.id),
        "tenant_id": row.tenant_id,
        "playbook_id": str(row.playbook_id),
        "playbook_version": row.playbook_version,
        "alert_id": str(row.alert_id) if row.alert_id else None,
        "incident_id": str(row.incident_id) if row.incident_id else None,
        "mode": row.mode,
        "status": row.status,
        "context": row.context,
        "steps": row.steps,
        "requested_by_id": str(row.requested_by_id) if row.requested_by_id else None,
        "approved_by_id": str(row.approved_by_id) if row.approved_by_id else None,
        "error": row.error,
        "created_at": row.created_at.isoformat() if row.created_at else None,
        "finished_at": row.finished_at.isoformat() if row.finished_at else None,
    }


@router.get("/playbooks")
def list_playbooks(
    actor: User = Depends(require_permission("playbooks:read")),
    db: Session = Depends(get_db),
    limit: int = Query(default=200, ge=1, le=500),
) -> list[dict]:
    rows = db.scalars(
        scoped(select(Playbook), Playbook, tenant_of(actor))
        .order_by(Playbook.created_at.desc())
        .limit(limit)
    ).all()
    return [_playbook_out(r) for r in rows]


@router.post("/playbooks", status_code=201)
def create_playbook(
    payload: PlaybookCreate,
    request: Request,
    actor: User = Depends(require_permission("playbooks:write")),
    db: Session = Depends(get_db),
) -> dict:
    row = playbooks.create_playbook(
        db,
        tenant_id=tenant_of(actor),
        actor=actor,
        name=payload.name,
        description=payload.description,
        definition=payload.definition,
        trigger=payload.trigger,
        ip_address=client_ip(request),
    )
    return _playbook_out(row, include_definition=True)


@router.get("/playbooks/{playbook_id}")
def get_playbook(
    playbook_id: uuid.UUID,
    actor: User = Depends(require_permission("playbooks:read")),
    db: Session = Depends(get_db),
) -> dict:
    row = playbooks.playbook_for_tenant(db, playbook_id, tenant_of(actor))
    out = _playbook_out(row, include_definition=True)
    versions = db.scalars(
        select(PlaybookVersion)
        .where(PlaybookVersion.playbook_id == row.id)
        .order_by(PlaybookVersion.version.desc())
    ).all()
    out["versions"] = [
        {
            "id": str(v.id),
            "version": v.version,
            "change_note": v.change_note,
            "definition": v.definition,
            "created_at": v.created_at.isoformat() if v.created_at else None,
        }
        for v in versions
    ]
    return out


@router.patch("/playbooks/{playbook_id}")
def update_playbook(
    playbook_id: uuid.UUID,
    payload: PlaybookUpdate,
    request: Request,
    actor: User = Depends(require_permission("playbooks:write")),
    db: Session = Depends(get_db),
) -> dict:
    row = playbooks.playbook_for_tenant(db, playbook_id, tenant_of(actor))
    updated = playbooks.update_playbook(
        db,
        playbook=row,
        actor=actor,
        description=payload.description,
        definition=payload.definition,
        trigger=payload.trigger,
        change_note=payload.change_note,
        ip_address=client_ip(request),
    )
    return _playbook_out(updated, include_definition=True)


@router.post("/playbooks/{playbook_id}/status")
def set_playbook_status(
    playbook_id: uuid.UUID,
    payload: PlaybookStatusUpdate,
    request: Request,
    actor: User = Depends(require_permission("playbooks:write")),
    db: Session = Depends(get_db),
) -> dict:
    row = playbooks.playbook_for_tenant(db, playbook_id, tenant_of(actor))
    updated = playbooks.set_status(
        db, playbook=row, actor=actor, status=payload.status, ip_address=client_ip(request)
    )
    return _playbook_out(updated)


@router.post("/playbooks/{playbook_id}/run", status_code=201)
def run_playbook(
    playbook_id: uuid.UUID,
    payload: PlaybookRunCreate,
    request: Request,
    actor: User = Depends(require_permission("playbooks:run")),
    db: Session = Depends(get_db),
) -> dict:
    row = playbooks.playbook_for_tenant(db, playbook_id, tenant_of(actor))
    run = playbooks.run_playbook(
        db,
        request.app.state.settings,
        playbook=row,
        actor=actor,
        mode=payload.mode,
        alert_id=payload.alert_id,
        incident_id=payload.incident_id,
        ip_address=client_ip(request),
        allow_draft=True,
    )
    return _run_out(run)


@router.get("/playbook-runs")
def list_playbook_runs(
    actor: User = Depends(require_permission("playbooks:read")),
    db: Session = Depends(get_db),
    limit: int = Query(default=100, ge=1, le=500),
    playbook_id: uuid.UUID | None = Query(default=None),
) -> list[dict]:
    statement = scoped(select(PlaybookRun), PlaybookRun, tenant_of(actor))
    if playbook_id is not None:
        statement = statement.where(PlaybookRun.playbook_id == playbook_id)
    rows = db.scalars(statement.order_by(PlaybookRun.created_at.desc()).limit(limit)).all()
    return [_run_out(r) for r in rows]


@router.get("/playbook-runs/{run_id}")
def get_playbook_run(
    run_id: uuid.UUID,
    actor: User = Depends(require_permission("playbooks:read")),
    db: Session = Depends(get_db),
) -> dict:
    return _run_out(playbooks.run_for_tenant(db, run_id, tenant_of(actor)))


@router.post("/playbook-runs/{run_id}/approve")
def approve_playbook_run(
    run_id: uuid.UUID,
    request: Request,
    actor: User = Depends(require_permission("playbooks:approve")),
    db: Session = Depends(get_db),
) -> dict:
    run = playbooks.run_for_tenant(db, run_id, tenant_of(actor))
    updated = playbooks.approve_run(
        db, request.app.state.settings, run=run, actor=actor, ip_address=client_ip(request)
    )
    return _run_out(updated)


@router.post("/playbook-runs/{run_id}/cancel")
def cancel_playbook_run(
    run_id: uuid.UUID,
    request: Request,
    actor: User = Depends(require_permission("playbooks:run")),
    db: Session = Depends(get_db),
) -> dict:
    run = playbooks.run_for_tenant(db, run_id, tenant_of(actor))
    updated = playbooks.cancel_run(db, run=run, actor=actor, ip_address=client_ip(request))
    return _run_out(updated)
