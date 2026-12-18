"""Phase 79: SOC and executive dashboards with scheduled PDF delivery."""

from __future__ import annotations

import hashlib
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from tecxe_api.core.config import Settings
from tecxe_api.core.errors import BadRequestError
from tecxe_api.db.base import as_utc, utcnow
from tecxe_api.models import (
    Alert,
    AuditLog,
    ComplianceReport,
    DashboardReport,
    Endpoint,
    Event,
    Incident,
    NotificationDelivery,
    PlaybookRun,
    ResponseAction,
    User,
)
from tecxe_api.services import pdf
from tecxe_api.services.audit import verify_audit_chain, record_audit

DASHBOARD_KINDS = ("soc", "executive")
SEVERITIES = ("critical", "high", "medium", "low", "informational")
MAX_EVENTS_SAMPLED = 50_000


def _period(days: int) -> tuple[datetime, datetime]:
    end = utcnow()
    return end - timedelta(days=days), end


def _alert_metrics(db: Session, tenant_id: str, start: datetime, end: datetime, days: int) -> dict[str, Any]:
    alerts = list(
        db.scalars(
            select(Alert).where(Alert.tenant_id == tenant_id, Alert.created_at >= start, Alert.created_at <= end)
        ).all()
    )
    by_severity = {sev: 0 for sev in SEVERITIES}
    by_status: dict[str, int] = {}
    by_rule: dict[str, int] = {}
    by_day: dict[str, int] = {}
    for alert in alerts:
        by_severity[alert.severity] = by_severity.get(alert.severity, 0) + 1
        by_status[alert.status] = by_status.get(alert.status, 0) + 1
        by_rule[alert.rule_id] = by_rule.get(alert.rule_id, 0) + 1
        day = as_utc(alert.created_at).strftime("%Y-%m-%d")
        by_day[day] = by_day.get(day, 0) + 1
    top_rules = sorted(by_rule.items(), key=lambda kv: (-kv[1], kv[0]))[:10]
    # MTTD: time between the earliest event referenced by an alert and alert creation.
    sample = [a for a in alerts if a.event_ids][:1000]
    event_ids: list[uuid.UUID] = []
    for alert in sample:
        for raw in alert.event_ids or []:
            try:
                event_ids.append(uuid.UUID(str(raw)))
            except (ValueError, TypeError):
                continue
    earliest: dict[uuid.UUID, datetime] = {}
    if event_ids:
        rows = db.execute(
            select(Event.id, Event.occurred_at).where(Event.id.in_(event_ids[:5000]))
        ).all()
        earliest = {row[0]: as_utc(row[1]) for row in rows}
    deltas: list[float] = []
    for alert in sample:
        times = [earliest[uuid.UUID(str(raw))] for raw in (alert.event_ids or []) if _uuid_or_none(raw) in earliest]
        if times:
            deltas.append(max(0.0, (as_utc(alert.created_at) - min(times)).total_seconds()))
    return {
        "total": len(alerts),
        "by_severity": by_severity,
        "by_status": by_status,
        "by_day": [{"date": d, "count": by_day[d]} for d in sorted(by_day)],
        "top_rules": [{"rule_id": r, "count": c} for r, c in top_rules],
        "mttd_seconds": round(sum(deltas) / len(deltas), 1) if deltas else None,
        "mttd_samples": len(deltas),
        "open_critical_high": sum(1 for a in alerts if a.severity in ("critical", "high") and a.status not in ("resolved", "false_positive")),
        "untriaged": by_status.get("new", 0),
    }


def _uuid_or_none(raw: Any) -> uuid.UUID | None:
    try:
        return uuid.UUID(str(raw))
    except (ValueError, TypeError):
        return None


def _incident_metrics(db: Session, tenant_id: str, start: datetime, end: datetime) -> dict[str, Any]:
    incidents = list(
        db.scalars(
            select(Incident).where(Incident.tenant_id == tenant_id, Incident.created_at >= start, Incident.created_at <= end)
        ).all()
    )
    closed = [i for i in incidents if i.closed_at is not None]
    durations = [(as_utc(i.closed_at) - as_utc(i.created_at)).total_seconds() for i in closed]
    open_rows = [i for i in incidents if i.status not in ("resolved", "closed")]
    by_severity: dict[str, int] = {}
    for inc in incidents:
        by_severity[inc.severity] = by_severity.get(inc.severity, 0) + 1
    return {
        "total": len(incidents),
        "open": len(open_rows),
        "resolved_or_closed": len(closed),
        "mttr_seconds": round(sum(durations) / len(durations), 1) if durations else None,
        "mttr_samples": len(durations),
        "by_severity": by_severity,
    }


def _workload_metrics(db: Session, tenant_id: str, start: datetime, end: datetime) -> list[dict[str, Any]]:
    users = {str(u.id): u for u in db.scalars(select(User).where(User.tenant_id == tenant_id)).all()}
    audit_counts: dict[str, int] = {}
    for row in db.execute(
        select(AuditLog.actor_id).where(
            AuditLog.tenant_id == tenant_id, AuditLog.actor_type == "user",
            AuditLog.created_at >= start, AuditLog.created_at <= end,
        )
    ).all():
        if row[0]:
            audit_counts[str(row[0])] = audit_counts.get(str(row[0]), 0) + 1
    response_counts: dict[str, int] = {}
    for row in db.execute(
        select(ResponseAction.requested_by_id).where(
            ResponseAction.tenant_id == tenant_id, ResponseAction.created_at >= start, ResponseAction.created_at <= end
        )
    ).all():
        if row[0]:
            response_counts[str(row[0])] = response_counts.get(str(row[0]), 0) + 1
    assigned: dict[str, int] = {}
    for row in db.execute(
        select(Incident.assigned_to_id).where(
            Incident.tenant_id == tenant_id, Incident.assigned_to_id.is_not(None),
            Incident.status.not_in(("resolved", "closed")),
        )
    ).all():
        assigned[str(row[0])] = assigned.get(str(row[0]), 0) + 1
    keys = set(audit_counts) | set(response_counts) | set(assigned)
    out: list[dict[str, Any]] = []
    for user_id in keys:
        user = users.get(user_id)
        out.append(
            {
                "user_id": user_id,
                "email": user.email if user else None,
                "audit_actions": audit_counts.get(user_id, 0),
                "response_actions_requested": response_counts.get(user_id, 0),
                "open_incidents_assigned": assigned.get(user_id, 0),
            }
        )
    out.sort(key=lambda item: (-(item["audit_actions"] + item["response_actions_requested"]), item["user_id"]))
    return out[:25]


def compute_soc_metrics(db: Session, tenant_id: str, period_days: int = 30) -> dict[str, Any]:
    period_days = max(1, min(365, int(period_days)))
    start, end = _period(period_days)
    endpoints = list(db.scalars(select(Endpoint).where(Endpoint.tenant_id == tenant_id)).all())
    active = [e for e in endpoints if e.status == "active"]
    cutoff = utcnow() - timedelta(hours=24)
    reporting = [e for e in active if e.last_seen_at is not None and as_utc(e.last_seen_at) >= cutoff]
    actions = db.execute(
        select(ResponseAction.status).where(
            ResponseAction.tenant_id == tenant_id, ResponseAction.created_at >= start, ResponseAction.created_at <= end
        )
    ).all()
    action_status: dict[str, int] = {}
    for row in actions:
        action_status[row[0]] = action_status.get(row[0], 0) + 1
    deliveries = db.execute(
        select(NotificationDelivery.status).where(
            NotificationDelivery.tenant_id == tenant_id,
            NotificationDelivery.created_at >= start, NotificationDelivery.created_at <= end,
        )
    ).all()
    delivery_status: dict[str, int] = {}
    for row in deliveries:
        delivery_status[row[0]] = delivery_status.get(row[0], 0) + 1
    playbook_runs = db.execute(
        select(PlaybookRun.status).where(
            PlaybookRun.tenant_id == tenant_id, PlaybookRun.created_at >= start, PlaybookRun.created_at <= end
        )
    ).all()
    run_status: dict[str, int] = {}
    for row in playbook_runs:
        run_status[row[0]] = run_status.get(row[0], 0) + 1
    event_count = 0
    try:
        from sqlalchemy import func

        event_count = int(
            db.scalar(
                select(func.count(Event.id)).where(
                    Event.tenant_id == tenant_id, Event.occurred_at >= start, Event.occurred_at <= end
                )
            )
            or 0
        )
    except Exception:
        event_count = 0
    return {
        "tenant_id": tenant_id,
        "period_days": period_days,
        "period_start": start.isoformat(),
        "period_end": end.isoformat(),
        "generated_at": utcnow().isoformat(),
        "alerts": _alert_metrics(db, tenant_id, start, end, period_days),
        "incidents": _incident_metrics(db, tenant_id, start, end),
        "endpoints": {"total": len(endpoints), "active": len(active), "reporting_last_24h": len(reporting)},
        "events_in_period": event_count,
        "response_actions": {"by_status": action_status, "total": len(actions)},
        "notifications": {"by_status": delivery_status, "total": len(deliveries)},
        "playbook_runs": {"by_status": run_status, "total": len(playbook_runs)},
        "analyst_workload": _workload_metrics(db, tenant_id, start, end),
    }


def compute_executive_posture(db: Session, tenant_id: str, period_days: int = 30) -> dict[str, Any]:
    soc = compute_soc_metrics(db, tenant_id, period_days)
    audit = verify_audit_chain(db, tenant_id)
    alerts = soc["alerts"]
    incidents = soc["incidents"]
    endpoints = soc["endpoints"]
    penalties = 0
    reasons: list[str] = []
    if not audit.get("ok"):
        penalties += 25
        reasons.append("audit chain integrity failure")
    open_critical = alerts["by_severity"].get("critical", 0) - sum(
        1 for _ in []  # placeholder for clarity; computed from unresolved below
    )
    # Unresolved critical/high alerts from the last period reduce the posture score.
    critical_open = 0
    high_open = 0
    for alert in db.scalars(
        select(Alert).where(
            Alert.tenant_id == tenant_id, Alert.severity.in_(("critical", "high")),
            Alert.status.not_in(("resolved", "false_positive")),
        )
    ).all():
        if alert.severity == "critical":
            critical_open += 1
        else:
            high_open += 1
    if critical_open:
        penalties += min(30, critical_open * 6)
        reasons.append(f"{critical_open} unresolved critical alert(s)")
    if high_open > 5:
        penalties += min(15, (high_open - 5) * 2)
        reasons.append(f"{high_open} unresolved high alerts")
    triage_ratio = None
    if alerts["total"]:
        untriaged = alerts["untriaged"]
        triage_ratio = round(1 - untriaged / alerts["total"], 3)
        if triage_ratio < 0.8:
            penalties += 10
            reasons.append(f"alert triage ratio {triage_ratio}")
    coverage = round(endpoints["reporting_last_24h"] / endpoints["active"], 3) if endpoints["active"] else 0.0
    if endpoints["active"] and coverage < 0.9:
        penalties += 10
        reasons.append(f"endpoint reporting coverage {coverage}")
    latest_compliance = db.scalar(
        select(ComplianceReport).where(ComplianceReport.tenant_id == tenant_id).order_by(ComplianceReport.created_at.desc()).limit(1)
    )
    compliance_summary = (
        {"framework": latest_compliance.framework, "score": (latest_compliance.summary or {}).get("score"), "created_at": as_utc(latest_compliance.created_at).isoformat()}
        if latest_compliance is not None
        else None
    )
    score = max(0, min(100, 100 - penalties))
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    return {
        "tenant_id": tenant_id,
        "period_days": soc["period_days"],
        "period_start": soc["period_start"],
        "period_end": soc["period_end"],
        "generated_at": soc["generated_at"],
        "posture_score": score,
        "grade": grade,
        "deductions": reasons,
        "audit_chain_ok": bool(audit.get("ok")),
        "open_critical_alerts": critical_open,
        "open_high_alerts": high_open,
        "open_incidents": incidents["open"],
        "alert_volume": alerts["total"],
        "alert_triage_ratio": triage_ratio,
        "mttd_seconds": alerts["mttd_seconds"],
        "mttr_seconds": incidents["mttr_seconds"],
        "endpoint_coverage": coverage,
        "active_endpoints": endpoints["active"],
        "latest_compliance": compliance_summary,
    }


def _render_soc_text(payload: dict[str, Any]) -> str:
    alerts = payload["alerts"]
    incidents = payload["incidents"]
    lines = [
        f"Tenant: {payload['tenant_id']}",
        f"Period: {payload['period_start']} to {payload['period_end']} ({payload['period_days']} days)",
        "",
        "ALERTS",
        f"  Total: {alerts['total']}",
        "  By severity: " + ", ".join(f"{k}={v}" for k, v in alerts["by_severity"].items()),
        f"  Untriaged: {alerts['untriaged']}",
        f"  Open critical/high: {alerts['open_critical_high']}",
        f"  MTTD: {alerts['mttd_seconds']} seconds ({alerts['mttd_samples']} samples)",
        "  Top rules:",
    ]
    for rule in alerts["top_rules"][:10]:
        lines.append(f"    {rule['rule_id']}: {rule['count']}")
    lines += [
        "",
        "INCIDENTS",
        f"  Total: {incidents['total']} | Open: {incidents['open']} | Resolved: {incidents['resolved_or_closed']}",
        f"  MTTR: {incidents['mttr_seconds']} seconds ({incidents['mttr_samples']} samples)",
        "",
        "ENDPOINTS",
        f"  Total: {payload['endpoints']['total']} | Active: {payload['endpoints']['active']} | Reporting 24h: {payload['endpoints']['reporting_last_24h']}",
        f"  Events in period: {payload['events_in_period']}",
        "",
        "RESPONSE ACTIONS",
        "  " + ", ".join(f"{k}={v}" for k, v in payload["response_actions"]["by_status"].items()) if payload["response_actions"]["by_status"] else "  none",
        "",
        "NOTIFICATIONS",
        "  " + ", ".join(f"{k}={v}" for k, v in payload["notifications"]["by_status"].items()) if payload["notifications"]["by_status"] else "  none",
        "",
        "ANALYST WORKLOAD",
    ]
    for row in payload["analyst_workload"]:
        lines.append(
            f"  {row.get('email') or row['user_id']}: audit_actions={row['audit_actions']} response_requests={row['response_actions_requested']} open_incidents={row['open_incidents_assigned']}"
        )
    if not payload["analyst_workload"]:
        lines.append("  none recorded")
    return "\n".join(lines)


def _render_exec_text(payload: dict[str, Any]) -> str:
    lines = [
        f"Tenant: {payload['tenant_id']}",
        f"Period: {payload['period_start']} to {payload['period_end']}",
        "",
        f"Security posture score: {payload['posture_score']}/100 (grade {payload['grade']})",
        f"Audit chain verified: {'yes' if payload['audit_chain_ok'] else 'NO'}",
        f"Open critical alerts: {payload['open_critical_alerts']}",
        f"Open high alerts: {payload['open_high_alerts']}",
        f"Open incidents: {payload['open_incidents']}",
        f"Alert volume: {payload['alert_volume']}",
        f"Alert triage ratio: {payload['alert_triage_ratio']}",
        f"Mean time to detect: {payload['mttd_seconds']} seconds",
        f"Mean time to respond: {payload['mttr_seconds']} seconds",
        f"Endpoint reporting coverage: {payload['endpoint_coverage']} ({payload['active_endpoints']} active endpoints)",
    ]
    if payload.get("latest_compliance"):
        comp = payload["latest_compliance"]
        lines.append(f"Latest compliance score: {comp.get('framework')} {comp.get('score')}")
    lines += ["", "Deductions:"]
    lines += [f"  - {reason}" for reason in payload["deductions"]] or ["  none"]
    return "\n".join(lines)


def generate_dashboard(
    db: Session, settings: Settings, *, tenant_id: str, kind: str, period_days: int = 30,
    actor: Any = None, ip_address: str | None = None,
) -> DashboardReport:
    if kind not in DASHBOARD_KINDS:
        raise BadRequestError("Unsupported dashboard kind.", details={"allowed": list(DASHBOARD_KINDS)})
    period_days = max(1, min(365, int(period_days)))
    payload = (
        compute_soc_metrics(db, tenant_id, period_days)
        if kind == "soc"
        else compute_executive_posture(db, tenant_id, period_days)
    )
    title = f"TECXE-Defender {'SOC Metrics' if kind == 'soc' else 'Executive Posture'} Report"
    text = (_render_soc_text(payload) if kind == "soc" else _render_exec_text(payload))
    pdf_bytes = pdf.render_text_pdf(title, text)
    base = Path(settings.artifact_write_dir or settings.data_dir or "data").resolve()
    safe_tenant = "".join(ch if ch.isalnum() or ch in "-_" else "_" for ch in tenant_id)
    directory = (base / "reports" / safe_tenant).resolve()
    directory.mkdir(parents=True, exist_ok=True)
    report_id = uuid.uuid4()
    filename = f"{kind}-{as_utc(utcnow()).strftime('%Y%m%dT%H%M%SZ')}-{report_id.hex[:8]}.pdf"
    path = directory / filename
    path.write_bytes(pdf_bytes)
    digest = hashlib.sha256(pdf_bytes).hexdigest()
    report = DashboardReport(
        id=report_id, tenant_id=tenant_id, kind=kind, period_days=period_days, payload=payload,
        pdf_path=str(path), sha256=digest, created_at=utcnow(),
    )
    db.add(report)
    record_audit(
        db, actor_type="user" if actor is not None else "system",
        actor_id=str(getattr(actor, "id", "dashboard_scheduler")), action="dashboard.report_generated",
        target_type="dashboard_report", target_id=str(report.id), ip_address=ip_address,
        details={"kind": kind, "period_days": period_days, "sha256": digest},
        user_id=getattr(actor, "id", None), tenant_id=tenant_id,
    )
    db.commit()
    db.refresh(report)
    return report
