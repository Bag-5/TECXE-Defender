"""Detection and alert management routes (Phases 16-17, 20)."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from tecxe_api.api.deps import client_ip, get_db, require_permission
from tecxe_api.core.errors import NotFoundError
from tecxe_api.db.base import utcnow
from tecxe_api.models import Alert, Detection, User
from tecxe_api.schemas.operations import (
    AiAnalysisOut,
    AlertOut,
    AlertUpdate,
    DetectionOut,
    IncidentOut,
)
from tecxe_api.services import ai as ai_service
from tecxe_api.services.audit import record_audit

router = APIRouter(tags=["alerts"])


@router.get("/detections", response_model=list[DetectionOut])
def list_detections(
    _: User = Depends(require_permission("detections:read")),
    db: Session = Depends(get_db),
    limit: int = Query(default=100, ge=1, le=500),
    endpoint_id: uuid.UUID | None = Query(default=None),
    severity: str | None = Query(default=None, max_length=32),
    rule_id: str | None = Query(default=None, max_length=100),
) -> list[DetectionOut]:
    statement = select(Detection)
    if endpoint_id:
        statement = statement.where(Detection.endpoint_id == endpoint_id)
    if severity:
        statement = statement.where(Detection.severity == severity)
    if rule_id:
        statement = statement.where(Detection.rule_id == rule_id)
    rows = db.scalars(statement.order_by(Detection.occurred_at.desc()).limit(limit)).all()
    return [DetectionOut.model_validate(row) for row in rows]


@router.get("/alerts", response_model=list[AlertOut])
def list_alerts(
    _: User = Depends(require_permission("alerts:read")),
    db: Session = Depends(get_db),
    limit: int = Query(default=100, ge=1, le=500),
    endpoint_id: uuid.UUID | None = Query(default=None),
    status: str | None = Query(default=None, max_length=32),
    severity: str | None = Query(default=None, max_length=32),
    category: str | None = Query(default=None, max_length=64),
    rule_id: str | None = Query(default=None, max_length=100),
) -> list[AlertOut]:
    statement = select(Alert)
    if endpoint_id:
        statement = statement.where(Alert.endpoint_id == endpoint_id)
    if status:
        statement = statement.where(Alert.status == status)
    if severity:
        statement = statement.where(Alert.severity == severity)
    if category:
        statement = statement.where(Alert.category == category)
    if rule_id:
        statement = statement.where(Alert.rule_id == rule_id)
    rows = db.scalars(statement.order_by(Alert.created_at.desc()).limit(limit)).all()
    return [AlertOut.model_validate(row) for row in rows]


@router.get("/alerts/{alert_id}", response_model=AlertOut)
def get_alert(
    alert_id: uuid.UUID,
    _: User = Depends(require_permission("alerts:read")),
    db: Session = Depends(get_db),
) -> AlertOut:
    alert = db.get(Alert, alert_id)
    if alert is None:
        raise NotFoundError("Alert was not found.")
    return AlertOut.model_validate(alert)


@router.patch("/alerts/{alert_id}", response_model=AlertOut)
def update_alert(
    alert_id: uuid.UUID,
    payload: AlertUpdate,
    request: Request,
    actor: User = Depends(require_permission("alerts:write")),
    db: Session = Depends(get_db),
) -> AlertOut:
    alert = db.get(Alert, alert_id)
    if alert is None:
        raise NotFoundError("Alert was not found.")
    now = utcnow()
    changes: dict[str, object] = {}
    if payload.status is not None and payload.status != alert.status:
        new_status = payload.status
        if new_status == "acknowledged" and alert.status in ("new", "acknowledged"):
            alert.acknowledged_at = alert.acknowledged_at or now
            alert.acknowledged_by_id = alert.acknowledged_by_id or actor.id
        elif new_status in ("resolved", "false_positive"):
            alert.closed_at = now
        elif new_status in ("new", "investigating"):
            alert.closed_at = None
        alert.status = new_status
        changes["status"] = new_status
        alert.updated_at = now
    if changes:
        record_audit(
            db,
            actor_type="user",
            actor_id=str(actor.id),
            action="alert.updated",
            target_type="alert",
            target_id=str(alert.id),
            ip_address=client_ip(request),
            details={"changes": changes, "note": payload.note or ""},
            user_id=actor.id,
        )
        db.commit()
        db.refresh(alert)
    return AlertOut.model_validate(alert)


@router.post("/alerts/{alert_id}/analyze", response_model=AiAnalysisOut)
def analyze_alert(
    alert_id: uuid.UUID,
    request: Request,
    actor: User = Depends(require_permission("ai:use")),
    db: Session = Depends(get_db),
) -> AiAnalysisOut:
    alert = db.get(Alert, alert_id)
    if alert is None:
        raise NotFoundError("Alert was not found.")
    record = ai_service.analyze_alert(db, request.app.state.settings, alert)
    record_audit(
        db,
        actor_type="user",
        actor_id=str(actor.id),
        action="ai.alert_analysis",
        target_type="alert",
        target_id=str(alert.id),
        ip_address=client_ip(request),
        details={"status": record.status, "model": record.model, "analysis_id": str(record.id)},
        user_id=actor.id,
    )
    db.commit()
    return AiAnalysisOut.model_validate(record)
