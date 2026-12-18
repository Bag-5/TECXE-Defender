"""Phase 69: external ticketing integration routes (Jira / ServiceNow)."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from tecxe_api.api.deps import client_ip, get_db, require_permission
from tecxe_api.models import Incident, TicketLink, TicketingConfig, User
from tecxe_api.schemas.enterprise import TicketingConfigUpsert, TicketLinkCreate
from tecxe_api.services import ticketing
from tecxe_api.services.tenancy import ensure_tenant, scoped, tenant_of

router = APIRouter(tags=["ticketing"])


def _link_out(row: TicketLink) -> dict:
    return {
        "id": str(row.id),
        "tenant_id": row.tenant_id,
        "incident_id": str(row.incident_id),
        "provider": row.provider,
        "external_id": row.external_id,
        "external_key": row.external_key,
        "external_url": row.external_url,
        "external_status": row.external_status,
        "external_updated_at": row.external_updated_at,
        "created_by_id": str(row.created_by_id) if row.created_by_id else None,
        "created_at": row.created_at.isoformat() if row.created_at else None,
        "last_synced_at": row.last_synced_at.isoformat() if row.last_synced_at else None,
    }


def _incident_for(db: Session, incident_id: uuid.UUID, tenant_id: str) -> Incident:
    row = db.get(Incident, incident_id)
    return ensure_tenant(row, tenant_id, "Incident")


@router.get("/ticketing/configs")
def list_ticketing_configs(
    actor: User = Depends(require_permission("tickets:read")),
    db: Session = Depends(get_db),
) -> list[dict]:
    rows = db.scalars(
        scoped(select(TicketingConfig), TicketingConfig, tenant_of(actor))
        .order_by(TicketingConfig.provider.asc())
    ).all()
    return [ticketing.redact_config(r) for r in rows]


@router.put("/ticketing/configs")
def upsert_ticketing_config(
    payload: TicketingConfigUpsert,
    request: Request,
    actor: User = Depends(require_permission("tickets:write")),
    db: Session = Depends(get_db),
) -> dict:
    row = ticketing.upsert_config(
        db,
        tenant_id=tenant_of(actor),
        actor=actor,
        provider=payload.provider,
        base_url=payload.base_url,
        config=payload.config,
        ip_address=client_ip(request),
    )
    return ticketing.redact_config(row)


@router.get("/ticketing/links")
def list_ticket_links(
    actor: User = Depends(require_permission("tickets:read")),
    db: Session = Depends(get_db),
    limit: int = Query(default=100, ge=1, le=500),
    incident_id: uuid.UUID | None = Query(default=None),
) -> list[dict]:
    statement = scoped(select(TicketLink), TicketLink, tenant_of(actor))
    if incident_id is not None:
        statement = statement.where(TicketLink.incident_id == incident_id)
    rows = db.scalars(statement.order_by(TicketLink.created_at.desc()).limit(limit)).all()
    return [_link_out(r) for r in rows]


@router.post("/ticketing/links", status_code=201)
def create_ticket_link(
    payload: TicketLinkCreate,
    request: Request,
    actor: User = Depends(require_permission("tickets:write")),
    db: Session = Depends(get_db),
) -> dict:
    incident = _incident_for(db, payload.incident_id, tenant_of(actor))
    row = ticketing.create_link(
        db,
        request.app.state.settings,
        actor=actor,
        incident=incident,
        provider=payload.provider,
        ip_address=client_ip(request),
    )
    return _link_out(row)


@router.get("/ticketing/links/{link_id}")
def get_ticket_link(
    link_id: uuid.UUID,
    actor: User = Depends(require_permission("tickets:read")),
    db: Session = Depends(get_db),
) -> dict:
    return _link_out(ticketing.link_for_tenant(db, link_id, tenant_of(actor)))


@router.post("/ticketing/links/{link_id}/sync")
def sync_ticket_link(
    link_id: uuid.UUID,
    request: Request,
    actor: User = Depends(require_permission("tickets:write")),
    db: Session = Depends(get_db),
) -> dict:
    tenant_id = tenant_of(actor)
    link = ticketing.link_for_tenant(db, link_id, tenant_id)
    incident = _incident_for(db, link.incident_id, tenant_id)
    return ticketing.sync_link(
        db,
        request.app.state.settings,
        link=link,
        incident=incident,
        actor=actor,
        ip_address=client_ip(request),
    )


@router.post("/ticketing/sync")
def sync_all_tickets(
    request: Request,
    actor: User = Depends(require_permission("tickets:write")),
    db: Session = Depends(get_db),
) -> dict:
    return ticketing.sync_all_links(db, request.app.state.settings, tenant_id=tenant_of(actor))
