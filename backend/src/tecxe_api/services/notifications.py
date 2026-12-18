"""Phase 68: alert notifications to email, Slack/Teams, PagerDuty and webhooks.

Routing rules match alerts by severity, category and rule id and fan out to
configured channels. Optional on-call schedules pick channels based on the
current UTC weekday/time. Deliveries are persisted with retries and backoff.
No always-on process is needed: a recurring job (or the worker) drains them.
"""

from __future__ import annotations

import json
import smtplib
import uuid
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from typing import Any
from urllib.parse import urlparse

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from tecxe_api.core.config import Settings
from tecxe_api.core.errors import BadRequestError, NotFoundError
from tecxe_api.core.logging import get_logger
from tecxe_api.db.base import as_utc, utcnow
from tecxe_api.models import (
    Alert,
    NotificationChannel,
    NotificationDelivery,
    NotificationRule,
)
from tecxe_api.services import jobs
from tecxe_api.services.audit import record_audit

logger = get_logger(__name__)

CHANNEL_KINDS = ("webhook", "slack", "teams", "pagerduty", "email")
MAX_DELIVERIES_PER_RUN = 100
RETRY_BASE_SECONDS = 30


def validate_channel(kind: str, config: dict[str, Any]) -> dict[str, Any]:
    if kind not in CHANNEL_KINDS:
        raise BadRequestError("Unsupported notification channel kind.", details={"allowed": list(CHANNEL_KINDS)})
    if not isinstance(config, dict):
        raise BadRequestError("Channel config must be an object.")
    clean: dict[str, Any] = {}
    if kind in ("webhook", "slack", "teams"):
        url = str(config.get("url") or "").strip()
        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https") or not parsed.netloc or len(url) > 1000:
            raise BadRequestError("Channel 'url' must be an http(s) URL.")
        clean["url"] = url
        if kind == "webhook":
            secret = config.get("secret")
            if secret:
                clean["secret"] = str(secret)[:300]
    elif kind == "pagerduty":
        routing_key = str(config.get("routing_key") or "").strip()
        if not routing_key or len(routing_key) > 200:
            raise BadRequestError("PagerDuty channel requires 'routing_key'.")
        clean["routing_key"] = routing_key
        clean["severity_map"] = dict(config.get("severity_map") or {}) if isinstance(config.get("severity_map"), dict) else {}
    elif kind == "email":
        recipients = config.get("recipients")
        if not isinstance(recipients, list) or not recipients:
            raise BadRequestError("Email channel requires a 'recipients' list.")
        cleaned = []
        for item in recipients[:20]:
            address = str(item).strip()
            if "@" not in address or len(address) > 320 or " " in address:
                raise BadRequestError("Invalid recipient email address.")
            cleaned.append(address)
        clean["recipients"] = cleaned
    return clean


def channel_payload(channel: NotificationChannel, delivery: NotificationDelivery) -> tuple[str, dict[str, str], dict[str, Any]]:
    """Return (url, headers, body) for HTTP-based channels."""
    cfg = channel.config or {}
    base = {
        "subject": delivery.subject,
        "body": delivery.body,
        "alert_id": str(delivery.alert_id) if delivery.alert_id else None,
        "incident_id": str(delivery.incident_id) if delivery.incident_id else None,
        "delivery_id": str(delivery.id),
        "details": delivery.payload,
    }
    headers = {"Content-Type": "application/json", "User-Agent": "TECXE-Defender/1.0"}
    if channel.kind == "slack":
        return cfg["url"], headers, {"text": f"*{delivery.subject}*\n{delivery.body}"}
    if channel.kind == "teams":
        return cfg["url"], headers, {
            "@type": "MessageCard",
            "@context": "http://schema.org/extensions",
            "summary": delivery.subject,
            "title": delivery.subject,
            "text": delivery.body,
        }
    if channel.kind == "pagerduty":
        sev = str((delivery.payload or {}).get("severity") or "high").lower()
        pd_sev = {"informational": "info", "low": "info", "medium": "warning", "high": "error", "critical": "critical"}.get(sev, "error")
        return (
            "https://events.pagerduty.com/v2/enqueue",
            headers,
            {
                "routing_key": cfg["routing_key"],
                "event_action": "trigger",
                "dedup_key": f"tecxe-{delivery.alert_id or delivery.id}",
                "payload": {
                    "summary": delivery.subject[:1024],
                    "severity": pd_sev,
                    "source": "TECXE-Defender",
                    "custom_details": base["details"],
                },
            },
        )
    return cfg["url"], headers, base


def _send_email(settings: Settings, config: dict[str, Any], delivery: NotificationDelivery) -> None:
    if not settings.smtp_host:
        raise RuntimeError("SMTP is not configured (SMTP_HOST).")
    message = EmailMessage()
    message["Subject"] = delivery.subject[:300]
    message["From"] = settings.smtp_from
    message["To"] = ", ".join(config.get("recipients") or [])
    message.set_content(delivery.body)
    with smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=15) as client:
        if settings.smtp_use_tls:
            client.starttls()
        if settings.smtp_username:
            password = settings.smtp_password.get_secret_value() if settings.smtp_password else ""
            client.login(settings.smtp_username, password)
        client.send_message(message)


def _send_http(settings: Settings, channel: NotificationChannel, delivery: NotificationDelivery) -> None:
    url, headers, body = channel_payload(channel, delivery)
    secret = str((channel.config or {}).get("secret") or "")
    raw = json.dumps(body, separators=(",", ":"), sort_keys=True)
    if secret:
        import hashlib
        import hmac

        signature = hmac.new(secret.encode("utf-8"), raw.encode("utf-8"), hashlib.sha256).hexdigest()
        headers["X-TECXE-Signature"] = f"sha256={signature}"
    with httpx.Client(timeout=10.0, follow_redirects=False) as client:
        response = client.post(url, content=raw.encode("utf-8"), headers=headers)
        if response.status_code >= 300:
            raise RuntimeError(f"HTTP {response.status_code}")


def send_delivery(db: Session, settings: Settings, delivery: NotificationDelivery) -> NotificationDelivery:
    channel = db.get(NotificationChannel, delivery.channel_id)
    now = utcnow()
    if channel is None or not channel.enabled:
        delivery.status = "dead"
        delivery.last_error = "channel is missing or disabled"
        delivery.attempts += 1
        db.commit()
        return delivery
    delivery.attempts += 1
    try:
        if channel.kind == "email":
            _send_email(settings, channel.config or {}, delivery)
        else:
            _send_http(settings, channel, delivery)
        delivery.status = "sent"
        delivery.sent_at = utcnow()
        delivery.last_error = None
    except Exception as exc:  # noqa: BLE001 - delivery failures are recorded, never raised
        delivery.last_error = f"{type(exc).__name__}: {str(exc)[:400]}"
        if delivery.attempts >= delivery.max_attempts:
            delivery.status = "dead"
        else:
            delivery.status = "queued"
            delivery.next_attempt_at = now + timedelta(seconds=RETRY_BASE_SECONDS * (2 ** (delivery.attempts - 1)))
        logger.warning(
            "notification delivery failed",
            extra={"event": "notification_failed", "channel": channel.kind, "attempts": delivery.attempts},
        )
    db.commit()
    db.refresh(delivery)
    return delivery


def process_due(db: Session, settings: Settings, *, tenant_id: str | None = None) -> int:
    now = utcnow()
    statement = select(NotificationDelivery).where(
        NotificationDelivery.status == "queued", NotificationDelivery.next_attempt_at <= now
    )
    if tenant_id is not None:
        statement = statement.where(NotificationDelivery.tenant_id == tenant_id)
    rows = list(
        db.scalars(statement.order_by(NotificationDelivery.next_attempt_at.asc()).limit(MAX_DELIVERIES_PER_RUN)).all()
    )
    for delivery in rows:
        send_delivery(db, settings, delivery)
    return len(rows)


def _on_call_channel_ids(rule: NotificationRule, now: datetime | None = None) -> list[str]:
    schedule = (rule.on_call or {}).get("schedule")
    if not isinstance(schedule, list):
        return []
    now = now or datetime.now(timezone.utc)
    weekday = now.weekday()
    hhmm = now.strftime("%H:%M")
    active: list[str] = []
    for window in schedule:
        if not isinstance(window, dict):
            continue
        days = window.get("days")
        if isinstance(days, list) and days and weekday not in [int(d) for d in days if str(d).isdigit()]:
            continue
        start = str(window.get("start") or "00:00")
        end = str(window.get("end") or "23:59")
        if start <= hhmm <= end:
            for cid in window.get("channel_ids") or []:
                if isinstance(cid, str):
                    active.append(cid)
    return active


def rule_matches_alert(db: Session, rule: NotificationRule, alert: Alert) -> list[str]:
    if not rule.enabled or rule.tenant_id != alert.tenant_id:
        return []
    if rule.severities and alert.severity not in rule.severities:
        return []
    if rule.categories and alert.category not in rule.categories:
        return []
    if rule.rule_ids and alert.rule_id not in rule.rule_ids:
        return []
    channel_ids = [str(c) for c in (rule.channel_ids or [])]
    for extra in _on_call_channel_ids(rule):
        if extra not in channel_ids:
            channel_ids.append(extra)
    valid: list[str] = []
    for raw in channel_ids:
        try:
            cid = uuid.UUID(raw)
        except (ValueError, TypeError):
            continue
        channel = db.get(NotificationChannel, cid)
        if channel is not None and channel.enabled and channel.tenant_id == alert.tenant_id:
            valid.append(str(cid))
    return valid


def queue_alert_notifications(
    db: Session,
    settings: Settings,
    alert: Alert,
    *,
    subject: str | None = None,
    body: str | None = None,
    channel_ids: list[uuid.UUID] | None = None,
) -> list[NotificationDelivery]:
    """Route an alert through matching rules (or explicit channels) into the queue."""
    tenant_id = alert.tenant_id
    targets: list[tuple[uuid.UUID, str]] = []
    if channel_ids:
        for cid in channel_ids:
            channel = db.get(NotificationChannel, cid)
            if channel is not None and channel.enabled and channel.tenant_id == tenant_id:
                targets.append((channel.id, "explicit"))
    else:
        rules = db.scalars(
            select(NotificationRule).where(
                NotificationRule.tenant_id == tenant_id, NotificationRule.enabled.is_(True)
            )
        ).all()
        for rule in rules:
            for raw in rule_matches_alert(db, rule, alert):
                targets.append((uuid.UUID(raw), rule.name))
    seen: set[uuid.UUID] = set()
    deliveries: list[NotificationDelivery] = []
    subject_line = subject or f"[{alert.severity.upper()}] {alert.title}"[:300]
    body_text = body or (
        f"Alert: {alert.title}\nSeverity: {alert.severity}\nCategory: {alert.category}\n"
        f"Rule: {alert.rule_id}\nConfidence: {alert.confidence}\nDescription: {alert.description}\n"
        f"Endpoint: {alert.endpoint_id}\nAlert ID: {alert.id}"
    )
    for cid, rule_name in targets:
        if cid in seen:
            continue
        seen.add(cid)
        delivery = NotificationDelivery(
            tenant_id=tenant_id,
            channel_id=cid,
            alert_id=alert.id,
            subject=subject_line,
            body=body_text,
            payload={
                "severity": alert.severity,
                "category": alert.category,
                "rule_id": alert.rule_id,
                "alert_title": alert.title,
                "rule_name": rule_name,
            },
            status="queued",
            attempts=0,
            max_attempts=max(1, settings.notification_max_attempts),
            next_attempt_at=utcnow(),
        )
        db.add(delivery)
        deliveries.append(delivery)
    if deliveries:
        db.flush()
    return deliveries


def notify_message(
    db: Session,
    settings: Settings,
    *,
    tenant_id: str,
    channel_ids: list[uuid.UUID],
    subject: str,
    body: str,
    payload: dict[str, Any] | None = None,
    alert_id: uuid.UUID | None = None,
    incident_id: uuid.UUID | None = None,
) -> list[NotificationDelivery]:
    created: list[NotificationDelivery] = []
    for cid in channel_ids:
        channel = db.get(NotificationChannel, cid)
        if channel is None or not channel.enabled or channel.tenant_id != tenant_id:
            continue
        delivery = NotificationDelivery(
            tenant_id=tenant_id,
            channel_id=channel.id,
            alert_id=alert_id,
            incident_id=incident_id,
            subject=subject[:300],
            body=body[:4000],
            payload=payload or {},
            status="queued",
            attempts=0,
            max_attempts=max(1, settings.notification_max_attempts),
            next_attempt_at=utcnow(),
        )
        db.add(delivery)
        created.append(delivery)
    if created:
        db.flush()
    return created


@jobs.register("notifications.deliver_pending")
def _job_deliver_pending(db: Session, payload: dict) -> None:
    from tecxe_api.core.config import get_settings

    process_due(db, get_settings(), tenant_id=payload.get("tenant_id"))
