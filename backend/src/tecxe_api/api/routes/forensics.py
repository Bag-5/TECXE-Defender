"""Phase 63: forensic collection routes (request, approve, inspect custody)."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from tecxe_api.api.deps import client_ip, get_db, require_permission
from tecxe_api.models import ForensicArtifact, ForensicCollection, User
from tecxe_api.schemas.enterprise import ForensicsDecision, ForensicsRequestCreate
from tecxe_api.services import forensics
from tecxe_api.services.tenancy import ensure_tenant, scoped, tenant_of

router = APIRouter(tags=["forensics"])


def _artifact_out(row: ForensicArtifact) -> dict:
    return {
        "id": str(row.id),
        "collection_id": str(row.collection_id),
        "name": row.name,
        "artifact_type": row.artifact_type,
        "size_bytes": row.size_bytes,
        "sha256": row.sha256,
        "sequence": row.sequence,
        "custody": row.custody,
        "collected_at": row.collected_at.isoformat() if row.collected_at else None,
    }


def _collection_out(db: Session, row: ForensicCollection, *, include_artifacts: bool = False) -> dict:
    out = {
        "id": str(row.id),
        "tenant_id": row.tenant_id,
        "endpoint_id": str(row.endpoint_id),
        "incident_id": str(row.incident_id) if row.incident_id else None,
        "artifacts_requested": row.artifacts,
        "reason": row.reason,
        "status": row.status,
        "requested_by_id": str(row.requested_by_id) if row.requested_by_id else None,
        "approved_by_id": str(row.approved_by_id) if row.approved_by_id else None,
        "failure_reason": row.failure_reason,
        "created_at": row.created_at.isoformat() if row.created_at else None,
        "approved_at": row.approved_at.isoformat() if row.approved_at else None,
        "completed_at": row.completed_at.isoformat() if row.completed_at else None,
        "expires_at": row.expires_at.isoformat() if row.expires_at else None,
    }
    if include_artifacts:
        artifacts = db.scalars(
            select(ForensicArtifact)
            .where(ForensicArtifact.collection_id == row.id)
            .order_by(ForensicArtifact.sequence.asc())
        ).all()
        out["artifacts"] = [_artifact_out(a) for a in artifacts]
    return out


@router.get("/forensics/artifact-types")
def artifact_types(_: User = Depends(require_permission("forensics:read"))) -> dict:
    return {"artifacts": forensics.ALLOWED_ARTIFACTS, "max_per_collection": forensics.MAX_ARTIFACTS_PER_COLLECTION}


@router.get("/forensics/collections")
def list_collections(
    actor: User = Depends(require_permission("forensics:read")),
    db: Session = Depends(get_db),
    limit: int = Query(default=100, ge=1, le=500),
    endpoint_id: uuid.UUID | None = Query(default=None),
    incident_id: uuid.UUID | None = Query(default=None),
    status: str | None = Query(default=None, max_length=24),
) -> list[dict]:
    tenant_id = tenant_of(actor)
    statement = scoped(select(ForensicCollection), ForensicCollection, tenant_id)
    if endpoint_id is not None:
        statement = statement.where(ForensicCollection.endpoint_id == endpoint_id)
    if incident_id is not None:
        statement = statement.where(ForensicCollection.incident_id == incident_id)
    if status:
        statement = statement.where(ForensicCollection.status == status)
    rows = db.scalars(statement.order_by(ForensicCollection.created_at.desc()).limit(limit)).all()
    return [_collection_out(db, r) for r in rows]


@router.post("/forensics/collections", status_code=201)
def request_collection(
    payload: ForensicsRequestCreate,
    request: Request,
    actor: User = Depends(require_permission("forensics:write")),
    db: Session = Depends(get_db),
) -> dict:
    row = forensics.request_collection(
        db,
        request.app.state.settings,
        tenant_id=tenant_of(actor),
        actor=actor,
        endpoint_id=payload.endpoint_id,
        incident_id=payload.incident_id,
        artifacts=payload.artifacts,
        reason=payload.reason,
        ip_address=client_ip(request),
    )
    return _collection_out(db, row)


@router.get("/forensics/collections/{collection_id}")
def get_collection(
    collection_id: uuid.UUID,
    actor: User = Depends(require_permission("forensics:read")),
    db: Session = Depends(get_db),
) -> dict:
    row = forensics.collection_for_tenant(db, collection_id, tenant_of(actor))
    return _collection_out(db, row, include_artifacts=True)


@router.post("/forensics/collections/{collection_id}/decision")
def decide_collection(
    collection_id: uuid.UUID,
    payload: ForensicsDecision,
    request: Request,
    actor: User = Depends(require_permission("forensics:approve")),
    db: Session = Depends(get_db),
) -> dict:
    row = forensics.collection_for_tenant(db, collection_id, tenant_of(actor))
    updated = forensics.decide_collection(
        db,
        collection=row,
        actor=actor,
        approve=payload.approve,
        reason=payload.reason,
        ip_address=client_ip(request),
    )
    return _collection_out(db, updated)


@router.get("/forensics/collections/{collection_id}/custody")
def verify_collection_custody(
    collection_id: uuid.UUID,
    actor: User = Depends(require_permission("forensics:read")),
    db: Session = Depends(get_db),
) -> dict:
    row = forensics.collection_for_tenant(db, collection_id, tenant_of(actor))
    return forensics.verify_custody(db, row)


@router.get("/forensics/artifacts/{artifact_id}")
def get_artifact(
    artifact_id: uuid.UUID,
    actor: User = Depends(require_permission("forensics:read")),
    db: Session = Depends(get_db),
) -> dict:
    tenant_id = tenant_of(actor)
    row = db.get(ForensicArtifact, artifact_id)
    ensure_tenant(row, tenant_id, "Forensic artifact")
    out = _artifact_out(row)
    out["storage_path"] = row.storage_path
    return out
