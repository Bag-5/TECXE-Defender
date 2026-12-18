"""Phase 70: SIEM export target routes and export runs."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from tecxe_api.api.deps import client_ip, get_db, require_permission
from tecxe_api.db.base import utcnow
from tecxe_api.models import SiemExportRun, SiemTarget, User
from tecxe_api.schemas.enterprise import SiemTargetCreate, SiemTargetUpdate
from tecxe_api.services import siem
from tecxe_api.services.audit import record_audit
from tecxe_api.services.tenancy import scoped, tenant_of

router = APIRouter(tags=["siem"])

_SECRET_KEYS = {"token", "api_key", "password", "shared_key", "secret"}


def _redact_config(config: dict) -> dict:
    out: dict = {}
    for key, value in (config or {}).items():
        if key in _SECRET_KEYS:
            out[key] = "***" if value else ""
        else:
            out[key] = value
    return out


def _target_out(row: SiemTarget) -> dict:
    return {
        "id": str(row.id),
        "tenant_id": row.tenant_id,
        "name": row.name,
        "kind": row.kind,
        "config": _redact_config(row.config),
        "min_severity": row.min_severity,
        "enabled": row.enabled,
        "created_at": row.created_at.isoformat() if row.created_at else None,
    }


def _run_out(row: SiemExportRun) -> dict:
    return {
        "id": str(row.id),
        "target_id": str(row.target_id),
        "tenant_id": row.tenant_id,
        "status": row.status,
        "count": row.count,
        "error": row.error,
        "started_at": row.started_at.isoformat() if row.started_at else None,
        "finished_at": row.finished_at.isoformat() if row.finished_at else None,
    }


@router.get("/siem/targets")
def list_siem_targets(
    actor: User = Depends(require_permission("siem:read")),
    db: Session = Depends(get_db),
) -> list[dict]:
    rows = db.scalars(
        scoped(select(SiemTarget), SiemTarget, tenant_of(actor)).order_by(SiemTarget.name.asc())
    ).all()
    return [_target_out(r) for r in rows]


@router.post("/siem/targets", status_code=201)
def create_siem_target(
    payload: SiemTargetCreate,
    request: Request,
    actor: User = Depends(require_permission("siem:write")),
    db: Session = Depends(get_db),
) -> dict:
    tenant_id = tenant_of(actor)
    clean = siem.validate_target(payload.kind, payload.config, payload.min_severity)
    row = SiemTarget(
        tenant_id=tenant_id,
        name=payload.name.strip()[:100],
        kind=payload.kind,
        config=clean,
        min_severity=payload.min_severity,
        enabled=True,
        created_at=utcnow(),
    )
    db.add(row)
    db.flush()
    record_audit(
        db,
        actor_type="user",
        actor_id=str(actor.id),
        action="siem.target_created",
        target_type="siem_target",
        target_id=str(row.id),
        ip_address=client_ip(request),
        details={"name": row.name, "kind": row.kind},
        user_id=actor.id,
        tenant_id=tenant_id,
    )
    db.commit()
    db.refresh(row)
    return _target_out(row)


@router.patch("/siem/targets/{target_id}")
def update_siem_target(
    target_id: uuid.UUID,
    payload: SiemTargetUpdate,
    request: Request,
    actor: User = Depends(require_permission("siem:write")),
    db: Session = Depends(get_db),
) -> dict:
    tenant_id = tenant_of(actor)
    row = siem.target_for_tenant(db, target_id, tenant_id)
    next_kind = row.kind
    next_min = payload.min_severity if payload.min_severity is not None else row.min_severity
    if payload.config is not None:
        row.config = siem.validate_target(next_kind, payload.config, next_min)
    if payload.min_severity is not None:
        row.min_severity = next_min
    if payload.name is not None:
        row.name = payload.name.strip()[:100]
    if payload.enabled is not None:
        row.enabled = payload.enabled
    record_audit(
        db,
        actor_type="user",
        actor_id=str(actor.id),
        action="siem.target_updated",
        target_type="siem_target",
        target_id=str(row.id),
        ip_address=client_ip(request),
        user_id=actor.id,
        tenant_id=tenant_id,
    )
    db.commit()
    db.refresh(row)
    return _target_out(row)


@router.delete("/siem/targets/{target_id}")
def delete_siem_target(
    target_id: uuid.UUID,
    request: Request,
    actor: User = Depends(require_permission("siem:write")),
    db: Session = Depends(get_db),
) -> dict:
    tenant_id = tenant_of(actor)
    row = siem.target_for_tenant(db, target_id, tenant_id)
    record_audit(
        db,
        actor_type="user",
        actor_id=str(actor.id),
        action="siem.target_deleted",
        target_type="siem_target",
        target_id=str(row.id),
        ip_address=client_ip(request),
        details={"name": row.name},
        user_id=actor.id,
        tenant_id=tenant_id,
    )
    db.delete(row)
    db.commit()
    return {"deleted": True, "id": str(target_id)}


@router.post("/siem/targets/{target_id}/export")
def export_siem_target(
    target_id: uuid.UUID,
    request: Request,
    actor: User = Depends(require_permission("siem:write")),
    db: Session = Depends(get_db),
) -> dict:
    target = siem.target_for_tenant(db, target_id, tenant_of(actor))
    return siem.export_target(
        db, request.app.state.settings, target, actor=actor, ip_address=client_ip(request)
    )


@router.post("/siem/export")
def export_all_siem_targets(
    request: Request,
    actor: User = Depends(require_permission("siem:write")),
    db: Session = Depends(get_db),
) -> dict:
    return siem.export_all_targets(db, request.app.state.settings, tenant_id=tenant_of(actor))


@router.get("/siem/runs")
def list_siem_runs(
    actor: User = Depends(require_permission("siem:read")),
    db: Session = Depends(get_db),
    limit: int = Query(default=100, ge=1, le=500),
    target_id: uuid.UUID | None = Query(default=None),
) -> list[dict]:
    statement = scoped(select(SiemExportRun), SiemExportRun, tenant_of(actor))
    if target_id is not None:
        statement = statement.where(SiemExportRun.target_id == target_id)
    rows = db.scalars(statement.order_by(SiemExportRun.started_at.desc()).limit(limit)).all()
    return [_run_out(r) for r in rows]
