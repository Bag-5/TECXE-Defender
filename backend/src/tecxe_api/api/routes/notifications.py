"""Phase 68: notification channels, routing rules, and delivery routes."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from tecxe_api.api.deps import client_ip, get_db, require_permission
from tecxe_api.core.errors import ConflictError
from tecxe_api.db.base import utcnow
from tecxe_api.models import (
    NotificationChannel,
    NotificationDelivery,
    NotificationRule,
    User,
)
from tecxe_api.schemas.enterprise import (
    NotificationChannelCreate,
    NotificationChannelUpdate,
    NotificationRuleCreate,
    NotificationRuleUpdate,
    NotificationSend,
    NotificationTest,
)
from tecxe_api.services import notifications
from tecxe_api.services.audit import record_audit
from tecxe_api.services.tenancy import ensure_tenant, scoped, tenant_of

router = APIRouter(tags=["notifications"])


def _channel_out(row: NotificationChannel) -> dict:
    return {
        "id": str(row.id),
        "tenant_id": row.tenant_id,
        "name": row.name,
        "kind": row.kind,
        "config": row.config if row.kind != "email" else {k: v for k, v in (row.config or {}).items() if k != "password"},
        "enabled": row.enabled,
        "created_at": row.created_at.isoformat() if row.created_at else None,
    }


def _rule_out(row: NotificationRule) -> dict:
    return {
        "id": str(row.id),
        "tenant_id": row.tenant_id,
        "name": row.name,
        "severities": row.severities,
        "categories": row.categories,
        "rule_ids": row.rule_ids,
        "channel_ids": row.channel_ids,
        "on_call": row.on_call,
        "enabled": row.enabled,
        "created_at": row.created_at.isoformat() if row.created_at else None,
    }


def _delivery_out(row: NotificationDelivery) -> dict:
    return {
        "id": str(row.id),
        "tenant_id": row.tenant_id,
        "channel_id": str(row.channel_id),
        "alert_id": str(row.alert_id) if row.alert_id else None,
        "incident_id": str(row.incident_id) if row.incident_id else None,
        "subject": row.subject,
        "body": row.body,
        "status": row.status,
        "attempts": row.attempts,
        "max_attempts": row.max_attempts,
        "next_attempt_at": row.next_attempt_at.isoformat() if row.next_attempt_at else None,
        "last_error": row.last_error,
        "created_at": row.created_at.isoformat() if row.created_at else None,
        "sent_at": row.sent_at.isoformat() if row.sent_at else None,
    }


def _channel_for(db: Session, channel_id: uuid.UUID, tenant_id: str) -> NotificationChannel:
    row = db.get(NotificationChannel, channel_id)
    ensure_tenant(row, tenant_id, "Notification channel")
    return row


def _rule_for(db: Session, rule_id: uuid.UUID, tenant_id: str) -> NotificationRule:
    row = db.get(NotificationRule, rule_id)
    ensure_tenant(row, tenant_id, "Notification rule")
    return row


@router.get("/notifications/channels")
def list_channels(
    actor: User = Depends(require_permission("notifications:read")),
    db: Session = Depends(get_db),
) -> list[dict]:
    rows = db.scalars(
        scoped(select(NotificationChannel), NotificationChannel, tenant_of(actor))
        .order_by(NotificationChannel.name.asc())
    ).all()
    return [_channel_out(r) for r in rows]


@router.post("/notifications/channels", status_code=201)
def create_channel(
    payload: NotificationChannelCreate,
    request: Request,
    actor: User = Depends(require_permission("notifications:write")),
    db: Session = Depends(get_db),
) -> dict:
    tenant_id = tenant_of(actor)
    name = payload.name.strip()
    if db.scalar(
        select(NotificationChannel).where(
            NotificationChannel.tenant_id == tenant_id, NotificationChannel.name == name
        )
    ) is not None:
        raise ConflictError("A channel with that name already exists.")
    clean = notifications.validate_channel(payload.kind, payload.config)
    row = NotificationChannel(
        tenant_id=tenant_id,
        name=name,
        kind=payload.kind,
        config=clean,
        enabled=True,
        created_by_id=actor.id,
        created_at=utcnow(),
    )
    db.add(row)
    db.flush()
    record_audit(
        db,
        actor_type="user",
        actor_id=str(actor.id),
        action="notification.channel_created",
        target_type="notification_channel",
        target_id=str(row.id),
        ip_address=client_ip(request),
        details={"name": name, "kind": payload.kind},
        user_id=actor.id,
        tenant_id=tenant_id,
    )
    db.commit()
    db.refresh(row)
    return _channel_out(row)


@router.patch("/notifications/channels/{channel_id}")
def update_channel(
    channel_id: uuid.UUID,
    payload: NotificationChannelUpdate,
    request: Request,
    actor: User = Depends(require_permission("notifications:write")),
    db: Session = Depends(get_db),
) -> dict:
    tenant_id = tenant_of(actor)
    row = _channel_for(db, channel_id, tenant_id)
    if payload.name is not None:
        name = payload.name.strip()
        collision = db.scalar(
            select(NotificationChannel).where(
                NotificationChannel.tenant_id == tenant_id,
                NotificationChannel.name == name,
                NotificationChannel.id != row.id,
            )
        )
        if collision is not None:
            raise ConflictError("A channel with that name already exists.")
        row.name = name
    if payload.config is not None:
        row.config = notifications.validate_channel(row.kind, payload.config)
    if payload.enabled is not None:
        row.enabled = payload.enabled
    record_audit(
        db,
        actor_type="user",
        actor_id=str(actor.id),
        action="notification.channel_updated",
        target_type="notification_channel",
        target_id=str(row.id),
        ip_address=client_ip(request),
        user_id=actor.id,
        tenant_id=tenant_id,
    )
    db.commit()
    db.refresh(row)
    return _channel_out(row)


@router.delete("/notifications/channels/{channel_id}")
def delete_channel(
    channel_id: uuid.UUID,
    request: Request,
    actor: User = Depends(require_permission("notifications:write")),
    db: Session = Depends(get_db),
) -> dict:
    tenant_id = tenant_of(actor)
    row = _channel_for(db, channel_id, tenant_id)
    record_audit(
        db,
        actor_type="user",
        actor_id=str(actor.id),
        action="notification.channel_deleted",
        target_type="notification_channel",
        target_id=str(row.id),
        ip_address=client_ip(request),
        details={"name": row.name},
        user_id=actor.id,
        tenant_id=tenant_id,
    )
    db.delete(row)
    db.commit()
    return {"deleted": True, "id": str(channel_id)}


@router.post("/notifications/channels/{channel_id}/test")
def test_channel(
    channel_id: uuid.UUID,
    payload: NotificationTest,
    request: Request,
    actor: User = Depends(require_permission("notifications:write")),
    db: Session = Depends(get_db),
) -> dict:
    tenant_id = tenant_of(actor)
    row = _channel_for(db, channel_id, tenant_id)
    deliveries = notifications.notify_message(
        db,
        request.app.state.settings,
        tenant_id=tenant_id,
        channel_ids=[row.id],
        subject=payload.subject,
        body=payload.body,
        payload={"test": True},
    )
    if not deliveries:
        raise ConflictError("Channel is disabled.")
    delivery = notifications.send_delivery(db, request.app.state.settings, deliveries[0])
    return _delivery_out(delivery)


@router.get("/notifications/rules")
def list_rules(
    actor: User = Depends(require_permission("notifications:read")),
    db: Session = Depends(get_db),
) -> list[dict]:
    rows = db.scalars(
        scoped(select(NotificationRule), NotificationRule, tenant_of(actor))
        .order_by(NotificationRule.created_at.desc())
    ).all()
    return [_rule_out(r) for r in rows]


@router.post("/notifications/rules", status_code=201)
def create_rule(
    payload: NotificationRuleCreate,
    request: Request,
    actor: User = Depends(require_permission("notifications:write")),
    db: Session = Depends(get_db),
) -> dict:
    tenant_id = tenant_of(actor)
    channel_ids: list[str] = []
    for cid in payload.channel_ids:
        _channel_for(db, cid, tenant_id)
        channel_ids.append(str(cid))
    row = NotificationRule(
        tenant_id=tenant_id,
        name=payload.name.strip(),
        severities=list(payload.severities),
        categories=list(payload.categories),
        rule_ids=list(payload.rule_ids),
        channel_ids=channel_ids,
        on_call=payload.on_call,
        enabled=payload.enabled,
        created_at=utcnow(),
    )
    db.add(row)
    db.flush()
    record_audit(
        db,
        actor_type="user",
        actor_id=str(actor.id),
        action="notification.rule_created",
        target_type="notification_rule",
        target_id=str(row.id),
        ip_address=client_ip(request),
        details={"name": row.name, "channel_ids": channel_ids},
        user_id=actor.id,
        tenant_id=tenant_id,
    )
    db.commit()
    db.refresh(row)
    return _rule_out(row)


@router.patch("/notifications/rules/{rule_id}")
def update_rule(
    rule_id: uuid.UUID,
    payload: NotificationRuleUpdate,
    request: Request,
    actor: User = Depends(require_permission("notifications:write")),
    db: Session = Depends(get_db),
) -> dict:
    tenant_id = tenant_of(actor)
    row = _rule_for(db, rule_id, tenant_id)
    if payload.name is not None:
        row.name = payload.name.strip()
    if payload.severities is not None:
        row.severities = list(payload.severities)
    if payload.categories is not None:
        row.categories = list(payload.categories)
    if payload.rule_ids is not None:
        row.rule_ids = list(payload.rule_ids)
    if payload.channel_ids is not None:
        channel_ids: list[str] = []
        for cid in payload.channel_ids:
            _channel_for(db, cid, tenant_id)
            channel_ids.append(str(cid))
        row.channel_ids = channel_ids
    if payload.on_call is not None:
        row.on_call = payload.on_call
    if payload.enabled is not None:
        row.enabled = payload.enabled
    record_audit(
        db,
        actor_type="user",
        actor_id=str(actor.id),
        action="notification.rule_updated",
        target_type="notification_rule",
        target_id=str(row.id),
        ip_address=client_ip(request),
        user_id=actor.id,
        tenant_id=tenant_id,
    )
    db.commit()
    db.refresh(row)
    return _rule_out(row)


@router.delete("/notifications/rules/{rule_id}")
def delete_rule(
    rule_id: uuid.UUID,
    request: Request,
    actor: User = Depends(require_permission("notifications:write")),
    db: Session = Depends(get_db),
) -> dict:
    tenant_id = tenant_of(actor)
    row = _rule_for(db, rule_id, tenant_id)
    record_audit(
        db,
        actor_type="user",
        actor_id=str(actor.id),
        action="notification.rule_deleted",
        target_type="notification_rule",
        target_id=str(row.id),
        ip_address=client_ip(request),
        details={"name": row.name},
        user_id=actor.id,
        tenant_id=tenant_id,
    )
    db.delete(row)
    db.commit()
    return {"deleted": True, "id": str(rule_id)}


@router.get("/notifications/deliveries")
def list_deliveries(
    actor: User = Depends(require_permission("notifications:read")),
    db: Session = Depends(get_db),
    limit: int = Query(default=100, ge=1, le=500),
    status: str | None = Query(default=None, max_length=16),
) -> list[dict]:
    statement = scoped(select(NotificationDelivery), NotificationDelivery, tenant_of(actor))
    if status:
        statement = statement.where(NotificationDelivery.status == status)
    rows = db.scalars(statement.order_by(NotificationDelivery.created_at.desc()).limit(limit)).all()
    return [_delivery_out(r) for r in rows]


@router.post("/notifications/send", status_code=201)
def send_notification(
    payload: NotificationSend,
    request: Request,
    actor: User = Depends(require_permission("notifications:write")),
    db: Session = Depends(get_db),
) -> dict:
    tenant_id = tenant_of(actor)
    deliveries = notifications.notify_message(
        db,
        request.app.state.settings,
        tenant_id=tenant_id,
        channel_ids=payload.channel_ids,
        subject=payload.subject,
        body=payload.body,
        alert_id=payload.alert_id,
        incident_id=payload.incident_id,
    )
    db.commit()
    record_audit(
        db,
        actor_type="user",
        actor_id=str(actor.id),
        action="notification.message_queued",
        target_type="notification_delivery",
        target_id=None,
        ip_address=client_ip(request),
        details={"queued": len(deliveries), "subject": payload.subject[:200]},
        user_id=actor.id,
        tenant_id=tenant_id,
    )
    db.commit()
    return {"queued": len(deliveries), "deliveries": [_delivery_out(d) for d in deliveries]}
