"""Phases 59-61: threat hunting queries, process trees, timelines, entity graph."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from tecxe_api.api.deps import client_ip, get_db, require_permission
from tecxe_api.core.errors import ConflictError, NotFoundError
from tecxe_api.db.base import utcnow
from tecxe_api.models import Alert, Incident, SavedQuery, User
from tecxe_api.schemas.enterprise import (
    HuntQueryRequest,
    SavedQueryCreate,
    SavedQueryUpdate,
)
from tecxe_api.services import hunting, investigation_graph
from tecxe_api.services.audit import record_audit
from tecxe_api.services.tenancy import ensure_tenant, scoped, tenant_of

router = APIRouter(tags=["hunting"])


def _saved_out(row: SavedQuery) -> dict:
    return {
        "id": str(row.id),
        "tenant_id": row.tenant_id,
        "name": row.name,
        "description": row.description,
        "query_text": row.query_text,
        "owner_id": str(row.owner_id) if row.owner_id else None,
        "is_shared": row.is_shared,
        "created_at": row.created_at.isoformat() if row.created_at else None,
        "updated_at": row.updated_at.isoformat() if row.updated_at else None,
    }


def _alert_for_tenant(db: Session, alert_id: uuid.UUID, tenant_id: str) -> Alert:
    alert = db.get(Alert, alert_id)
    return ensure_tenant(alert, tenant_id, "Alert")


def _incident_for_tenant(db: Session, incident_id: uuid.UUID, tenant_id: str) -> Incident:
    incident = db.get(Incident, incident_id)
    return ensure_tenant(incident, tenant_id, "Incident")


@router.get("/hunting/describe")
def describe_hunting(
    _: User = Depends(require_permission("hunting:read")),
) -> dict:
    return hunting.describe_query()


@router.post("/hunting/query")
def run_hunting_query(
    payload: HuntQueryRequest,
    request: Request,
    actor: User = Depends(require_permission("hunting:read")),
    db: Session = Depends(get_db),
) -> dict:
    tenant_id = tenant_of(actor)
    if payload.limit is not None:
        text = f"{payload.query.strip()} | limit {payload.limit}"
        # An explicit limit pipeline stage is only appended when not already present.
        if "| limit" in payload.query.lower():
            text = payload.query.strip()
    else:
        text = payload.query
    result = hunting.execute_query(db, text, tenant_id=tenant_id)
    record_audit(
        db,
        actor_type="user",
        actor_id=str(actor.id),
        action="hunting.query_executed",
        target_type="query",
        target_id=None,
        ip_address=client_ip(request),
        details={"query": payload.query[:500], "row_count": result.get("row_count"), "took_ms": result.get("took_ms")},
        user_id=actor.id,
        tenant_id=tenant_id,
    )
    db.commit()
    return result


@router.get("/hunting/saved-queries")
def list_saved_queries(
    actor: User = Depends(require_permission("hunting:read")),
    db: Session = Depends(get_db),
) -> list[dict]:
    tenant_id = tenant_of(actor)
    statement = scoped(select(SavedQuery), SavedQuery, tenant_id)
    rows = db.scalars(statement.order_by(SavedQuery.name.asc())).all()
    return [_saved_out(r) for r in rows if r.is_shared or r.owner_id == actor.id]


@router.post("/hunting/saved-queries", status_code=201)
def create_saved_query(
    payload: SavedQueryCreate,
    request: Request,
    actor: User = Depends(require_permission("hunting:write")),
    db: Session = Depends(get_db),
) -> dict:
    tenant_id = tenant_of(actor)
    hunting.compile_query(payload.query_text)
    name = payload.name.strip()
    if db.scalar(
        select(SavedQuery).where(SavedQuery.tenant_id == tenant_id, SavedQuery.name == name)
    ) is not None:
        raise ConflictError("A saved query with that name already exists.")
    row = SavedQuery(
        tenant_id=tenant_id,
        name=name,
        description=payload.description.strip(),
        query_text=payload.query_text.strip(),
        owner_id=actor.id,
        is_shared=payload.is_shared,
        created_at=utcnow(),
        updated_at=utcnow(),
    )
    db.add(row)
    db.flush()
    record_audit(
        db,
        actor_type="user",
        actor_id=str(actor.id),
        action="hunting.saved_query_created",
        target_type="saved_query",
        target_id=str(row.id),
        ip_address=client_ip(request),
        details={"name": name},
        user_id=actor.id,
        tenant_id=tenant_id,
    )
    db.commit()
    db.refresh(row)
    return _saved_out(row)


def _saved_for_tenant(db: Session, query_id: uuid.UUID, tenant_id: str) -> SavedQuery:
    row = db.get(SavedQuery, query_id)
    return ensure_tenant(row, tenant_id, "Saved query")


@router.patch("/hunting/saved-queries/{query_id}")
def update_saved_query(
    query_id: uuid.UUID,
    payload: SavedQueryUpdate,
    request: Request,
    actor: User = Depends(require_permission("hunting:write")),
    db: Session = Depends(get_db),
) -> dict:
    tenant_id = tenant_of(actor)
    row = _saved_for_tenant(db, query_id, tenant_id)
    if payload.name is not None:
        name = payload.name.strip()
        collision = db.scalar(
            select(SavedQuery).where(
                SavedQuery.tenant_id == tenant_id, SavedQuery.name == name, SavedQuery.id != row.id
            )
        )
        if collision is not None:
            raise ConflictError("A saved query with that name already exists.")
        row.name = name
    if payload.description is not None:
        row.description = payload.description.strip()
    if payload.query_text is not None:
        hunting.compile_query(payload.query_text)
        row.query_text = payload.query_text.strip()
    if payload.is_shared is not None:
        row.is_shared = payload.is_shared
    row.updated_at = utcnow()
    record_audit(
        db,
        actor_type="user",
        actor_id=str(actor.id),
        action="hunting.saved_query_updated",
        target_type="saved_query",
        target_id=str(row.id),
        ip_address=client_ip(request),
        user_id=actor.id,
        tenant_id=tenant_id,
    )
    db.commit()
    db.refresh(row)
    return _saved_out(row)


@router.delete("/hunting/saved-queries/{query_id}")
def delete_saved_query(
    query_id: uuid.UUID,
    request: Request,
    actor: User = Depends(require_permission("hunting:write")),
    db: Session = Depends(get_db),
) -> dict:
    tenant_id = tenant_of(actor)
    row = _saved_for_tenant(db, query_id, tenant_id)
    record_audit(
        db,
        actor_type="user",
        actor_id=str(actor.id),
        action="hunting.saved_query_deleted",
        target_type="saved_query",
        target_id=str(row.id),
        ip_address=client_ip(request),
        details={"name": row.name},
        user_id=actor.id,
        tenant_id=tenant_id,
    )
    db.delete(row)
    db.commit()
    return {"deleted": True, "id": str(query_id)}


# --- Investigation views ---------------------------------------------------


@router.get("/alerts/{alert_id}/process-tree")
def alert_process_tree(
    alert_id: uuid.UUID,
    actor: User = Depends(require_permission("hunting:read")),
    db: Session = Depends(get_db),
) -> dict:
    tenant_id = tenant_of(actor)
    alert = _alert_for_tenant(db, alert_id, tenant_id)
    return investigation_graph.alert_process_tree(db, alert, tenant_id)


@router.get("/incidents/{incident_id}/process-trees")
def incident_process_trees(
    incident_id: uuid.UUID,
    actor: User = Depends(require_permission("hunting:read")),
    db: Session = Depends(get_db),
) -> dict:
    tenant_id = tenant_of(actor)
    incident = _incident_for_tenant(db, incident_id, tenant_id)
    return investigation_graph.incident_process_trees(db, incident, tenant_id)


@router.get("/investigation/timeline")
def investigation_timeline(
    actor: User = Depends(require_permission("hunting:read")),
    db: Session = Depends(get_db),
    alert_id: uuid.UUID | None = Query(default=None),
    incident_id: uuid.UUID | None = Query(default=None),
    limit: int = Query(default=500, ge=1, le=2000),
) -> dict:
    tenant_id = tenant_of(actor)
    if alert_id is not None:
        _alert_for_tenant(db, alert_id, tenant_id)
    if incident_id is not None:
        _incident_for_tenant(db, incident_id, tenant_id)
    return investigation_graph.attack_timeline(
        db, tenant_id=tenant_id, alert_id=alert_id, incident_id=incident_id, limit=limit
    )


@router.get("/investigation/graph")
def investigation_graph_view(
    actor: User = Depends(require_permission("hunting:read")),
    db: Session = Depends(get_db),
    alert_id: uuid.UUID | None = Query(default=None),
    incident_id: uuid.UUID | None = Query(default=None),
    endpoint_id: uuid.UUID | None = Query(default=None),
    limit: int = Query(default=500, ge=1, le=2000),
) -> dict:
    tenant_id = tenant_of(actor)
    if alert_id is not None:
        _alert_for_tenant(db, alert_id, tenant_id)
    if incident_id is not None:
        _incident_for_tenant(db, incident_id, tenant_id)
    return investigation_graph.build_entity_graph(
        db,
        tenant_id=tenant_id,
        alert_id=alert_id,
        incident_id=incident_id,
        endpoint_id=endpoint_id,
        limit=limit,
    )


@router.get("/investigation/entities/{node_type}/{value}")
def investigation_entity_details(
    node_type: str,
    value: str,
    actor: User = Depends(require_permission("hunting:read")),
    db: Session = Depends(get_db),
    limit: int = Query(default=100, ge=1, le=500),
) -> dict:
    tenant_id = tenant_of(actor)
    return investigation_graph.entity_details(db, tenant_id=tenant_id, node_type=node_type, value=value, limit=limit)
