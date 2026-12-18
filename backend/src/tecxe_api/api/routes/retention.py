"""Phase 64: telemetry retention policy and archive routes."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from tecxe_api.api.deps import client_ip, get_db, require_permission
from tecxe_api.models import TelemetryArchive, User
from tecxe_api.schemas.enterprise import RetentionPolicyUpdate
from tecxe_api.services import retention
from tecxe_api.services.tenancy import scoped, tenant_of

router = APIRouter(tags=["retention"])


def _policy_out(row: object) -> dict:
    return {
        "id": str(row.id),
        "tenant_id": row.tenant_id,
        "hot_days": row.hot_days,
        "archive_days": row.archive_days,
        "enabled": row.enabled,
        "updated_by_id": str(row.updated_by_id) if row.updated_by_id else None,
        "updated_at": row.updated_at.isoformat() if row.updated_at else None,
    }


def _archive_out(row: TelemetryArchive) -> dict:
    return {
        "id": str(row.id),
        "tenant_id": row.tenant_id,
        "period_start": row.period_start.isoformat() if row.period_start else None,
        "period_end": row.period_end.isoformat() if row.period_end else None,
        "format": row.format,
        "sha256": row.sha256,
        "row_count": row.row_count,
        "size_bytes": row.size_bytes,
        "created_at": row.created_at.isoformat() if row.created_at else None,
    }


@router.get("/retention/policy")
def get_retention_policy(
    actor: User = Depends(require_permission("retention:read")),
    db: Session = Depends(get_db),
) -> dict:
    policy = retention.get_policy(db, tenant_of(actor))
    db.commit()
    return _policy_out(policy)


@router.patch("/retention/policy")
def update_retention_policy(
    payload: RetentionPolicyUpdate,
    request: Request,
    actor: User = Depends(require_permission("retention:write")),
    db: Session = Depends(get_db),
) -> dict:
    policy = retention.update_policy(
        db,
        tenant_id=tenant_of(actor),
        actor=actor,
        hot_days=payload.hot_days,
        archive_days=payload.archive_days,
        enabled=payload.enabled,
        ip_address=client_ip(request),
    )
    return _policy_out(policy)


@router.get("/retention/archives")
def list_archives(
    actor: User = Depends(require_permission("retention:read")),
    db: Session = Depends(get_db),
    limit: int = Query(default=100, ge=1, le=500),
) -> list[dict]:
    rows = db.scalars(
        scoped(select(TelemetryArchive), TelemetryArchive, tenant_of(actor))
        .order_by(TelemetryArchive.period_start.desc())
        .limit(limit)
    ).all()
    return [_archive_out(r) for r in rows]


@router.post("/retention/run")
def run_retention_now(
    request: Request,
    actor: User = Depends(require_permission("retention:write")),
    db: Session = Depends(get_db),
) -> dict:
    return retention.archive_for_tenant(db, request.app.state.settings, tenant_of(actor))


@router.post("/retention/archives/{archive_id}/verify")
def verify_archive(
    archive_id: uuid.UUID,
    actor: User = Depends(require_permission("retention:read")),
    db: Session = Depends(get_db),
) -> dict:
    archive = db.get(TelemetryArchive, archive_id)
    from tecxe_api.core.errors import NotFoundError

    if archive is None or archive.tenant_id != tenant_of(actor):
        raise NotFoundError("Archive was not found.")
    return retention.restore_archive(db, archive, tenant_of(actor))
