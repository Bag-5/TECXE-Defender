"""Dashboard endpoint, event, overview, and audit routes (Phases 07, 10)."""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from tecxe_api.api.deps import client_ip, get_db, require_permission
from tecxe_api.core.config import Settings
from tecxe_api.core.errors import NotFoundError
from tecxe_api.db.base import utcnow
from tecxe_api.models import (
    AgentCredential,
    AuditLog,
    Endpoint,
    EndpointHealth,
    Event,
    User,
    compute_endpoint_status,
)
from tecxe_api.schemas.endpoint import (
    AuditLogOut,
    EndpointOut,
    EventOut,
    HealthSampleOut,
    OverviewOut,
)
from tecxe_api.services.audit import record_audit

router = APIRouter(tags=["dashboard"])


def _latest_health_map(db: Session, endpoint_ids: list[uuid.UUID]) -> dict[uuid.UUID, EndpointHealth]:
    if not endpoint_ids:
        return {}
    newest = (
        select(
            EndpointHealth.endpoint_id.label("endpoint_id"),
            func.max(EndpointHealth.recorded_at).label("max_recorded_at"),
        )
        .where(EndpointHealth.endpoint_id.in_(endpoint_ids))
        .group_by(EndpointHealth.endpoint_id)
        .subquery()
    )
    rows = db.scalars(
        select(EndpointHealth)
        .join(
            newest,
            (EndpointHealth.endpoint_id == newest.c.endpoint_id)
            & (EndpointHealth.recorded_at == newest.c.max_recorded_at),
        )
        .order_by(EndpointHealth.recorded_at.desc())
    ).all()
    result: dict[uuid.UUID, EndpointHealth] = {}
    for row in rows:
        # Duplicate timestamps would return multiple rows; keep the first (newest).
        result.setdefault(row.endpoint_id, row)
    return result


def _serialize_endpoint(
    endpoint: Endpoint,
    health: EndpointHealth | None,
    settings: Settings,
    now: datetime,
) -> EndpointOut:
    return EndpointOut(
        id=endpoint.id,
        hostname=endpoint.hostname,
        device_id=endpoint.device_id,
        os_name=endpoint.os_name,
        os_version=endpoint.os_version,
        architecture=endpoint.architecture,
        agent_version=endpoint.agent_version,
        ip_address=endpoint.ip_address,
        status=compute_endpoint_status(
            endpoint.status,
            endpoint.last_seen_at,
            settings.endpoint_offline_after_seconds,
            now,
        ),
        registered_at=endpoint.registered_at,
        last_seen_at=endpoint.last_seen_at,
        latest_health=HealthSampleOut.model_validate(health) if health else None,
    )


@router.get("/endpoints", response_model=list[EndpointOut])
def list_endpoints(
    request: Request,
    _: User = Depends(require_permission("endpoints:read")),
    db: Session = Depends(get_db),
) -> list[EndpointOut]:
    settings: Settings = request.app.state.settings
    now = utcnow()
    endpoints = db.scalars(
        select(Endpoint).order_by(Endpoint.registered_at.desc()).limit(500)
    ).all()
    health_map = _latest_health_map(db, [e.id for e in endpoints])
    return [
        _serialize_endpoint(e, health_map.get(e.id), settings, now) for e in endpoints
    ]


@router.get("/endpoints/{endpoint_id}", response_model=EndpointOut)
def get_endpoint(
    endpoint_id: uuid.UUID,
    request: Request,
    _: User = Depends(require_permission("endpoints:read")),
    db: Session = Depends(get_db),
) -> EndpointOut:
    endpoint = db.get(Endpoint, endpoint_id)
    if endpoint is None:
        raise NotFoundError("Endpoint was not found.")
    health = _latest_health_map(db, [endpoint.id]).get(endpoint.id)
    return _serialize_endpoint(
        endpoint, health, request.app.state.settings, utcnow()
    )


@router.post("/endpoints/{endpoint_id}/revoke", response_model=EndpointOut)
def revoke_endpoint(
    endpoint_id: uuid.UUID,
    request: Request,
    actor: User = Depends(require_permission("endpoints:write")),
    db: Session = Depends(get_db),
) -> EndpointOut:
    endpoint = db.get(Endpoint, endpoint_id)
    if endpoint is None:
        raise NotFoundError("Endpoint was not found.")
    now = utcnow()
    if endpoint.status != "revoked":
        endpoint.status = "revoked"
        credentials = db.scalars(
            select(AgentCredential).where(
                AgentCredential.endpoint_id == endpoint.id,
                AgentCredential.revoked_at.is_(None),
            )
        ).all()
        for credential in credentials:
            credential.revoked_at = now
        record_audit(
            db,
            actor_type="user",
            actor_id=str(actor.id),
            action="endpoint.revoked",
            target_type="endpoint",
            target_id=str(endpoint.id),
            ip_address=client_ip(request),
            details={"hostname": endpoint.hostname},
            user_id=actor.id,
        )
        db.commit()
        db.refresh(endpoint)
    health = _latest_health_map(db, [endpoint.id]).get(endpoint.id)
    return _serialize_endpoint(endpoint, health, request.app.state.settings, now)


@router.get("/endpoints/{endpoint_id}/events", response_model=list[EventOut])
def list_endpoint_events(
    endpoint_id: uuid.UUID,
    _: User = Depends(require_permission("events:read")),
    db: Session = Depends(get_db),
    limit: int = Query(default=50, ge=1, le=500),
    category: str | None = Query(default=None, max_length=64),
) -> list[EventOut]:
    if db.get(Endpoint, endpoint_id) is None:
        raise NotFoundError("Endpoint was not found.")
    statement = select(Event).where(Event.endpoint_id == endpoint_id)
    if category:
        statement = statement.where(Event.category == category)
    events = db.scalars(
        statement.order_by(Event.occurred_at.desc()).limit(limit)
    ).all()
    return [EventOut.model_validate(event) for event in events]


@router.get("/events", response_model=list[EventOut])
def list_events(
    _: User = Depends(require_permission("events:read")),
    db: Session = Depends(get_db),
    limit: int = Query(default=100, ge=1, le=500),
    endpoint_id: uuid.UUID | None = Query(default=None),
    category: str | None = Query(default=None, max_length=64),
    event_type: str | None = Query(default=None, max_length=100),
) -> list[EventOut]:
    statement = select(Event)
    if endpoint_id is not None:
        statement = statement.where(Event.endpoint_id == endpoint_id)
    if category:
        statement = statement.where(Event.category == category)
    if event_type:
        statement = statement.where(Event.event_type == event_type)
    events = db.scalars(
        statement.order_by(Event.occurred_at.desc()).limit(limit)
    ).all()
    return [EventOut.model_validate(event) for event in events]


@router.get("/overview", response_model=OverviewOut)
def overview(
    request: Request,
    _: User = Depends(require_permission("endpoints:read")),
    db: Session = Depends(get_db),
) -> OverviewOut:
    settings: Settings = request.app.state.settings
    now = utcnow()
    endpoints = db.scalars(select(Endpoint)).all()
    statuses = [
        compute_endpoint_status(
            e.status, e.last_seen_at, settings.endpoint_offline_after_seconds, now
        )
        for e in endpoints
    ]
    since = now - timedelta(hours=24)

    events_total = db.scalar(select(func.count()).select_from(Event)) or 0
    events_last_24h = (
        db.scalar(
            select(func.count()).select_from(Event).where(Event.occurred_at >= since)
        )
        or 0
    )
    category_rows = db.execute(
        select(Event.category, func.count())
        .where(Event.occurred_at >= since)
        .group_by(Event.category)
    ).all()
    recent = db.scalars(
        select(Event).order_by(Event.occurred_at.desc()).limit(10)
    ).all()

    return OverviewOut(
        endpoints_total=len(endpoints),
        endpoints_online=statuses.count("online"),
        endpoints_offline=statuses.count("offline"),
        endpoints_revoked=statuses.count("revoked"),
        events_total=int(events_total),
        events_last_24h=int(events_last_24h),
        events_by_category_last_24h={str(cat): int(count) for cat, count in category_rows},
        recent_events=[EventOut.model_validate(event) for event in recent],
    )


@router.get("/audit-logs", response_model=list[AuditLogOut])
def list_audit_logs(
    _: User = Depends(require_permission("audit:read")),
    db: Session = Depends(get_db),
    limit: int = Query(default=100, ge=1, le=500),
) -> list[AuditLogOut]:
    logs = db.scalars(
        select(AuditLog).order_by(AuditLog.created_at.desc()).limit(limit)
    ).all()
    return [AuditLogOut.model_validate(log) for log in logs]
