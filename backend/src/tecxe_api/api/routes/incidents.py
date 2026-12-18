"""Incident management, timeline, AI analysis, and report generation (Phases 18-23)."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import PlainTextResponse, Response
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from tecxe_api.api.deps import client_ip, get_db, require_permission
from tecxe_api.core.errors import BadRequestError, NotFoundError
from tecxe_api.db.base import utcnow
from tecxe_api.models import (
    Alert,
    Incident,
    IncidentAlert,
    InvestigationNote,
    Report,
    User,
    SEVERITY_RANK,
)
from tecxe_api.schemas.operations import (
    AiAnalysisOut,
    IncidentAlertOut,
    IncidentCreate,
    IncidentDetailOut,
    IncidentLinkAlert,
    IncidentNoteCreate,
    IncidentNoteOut,
    IncidentOut,
    IncidentTimelineOut,
    IncidentUpdate,
    ReportGenerateRequest,
    ReportOut,
    ReportSummaryOut,
)
from tecxe_api.services import ai as ai_service
from tecxe_api.services.audit import record_audit
from tecxe_api.services.investigation import build_timeline, generate_report

router = APIRouter(tags=["incidents"])


def _incident_out(db: Session, incident: Incident) -> IncidentOut:
    links = db.scalars(
        select(IncidentAlert).where(IncidentAlert.incident_id == incident.id)
    ).all()
    endpoint_ids: list[uuid.UUID] = []
    if links:
        alerts = db.scalars(
            select(Alert).where(Alert.id.in_([link.alert_id for link in links]))
        ).all()
        for alert in alerts:
            if alert.endpoint_id not in endpoint_ids:
                endpoint_ids.append(alert.endpoint_id)
    return IncidentOut(
        id=incident.id,
        title=incident.title,
        summary=incident.summary,
        status=incident.status,
        severity=incident.severity,
        assigned_to_id=incident.assigned_to_id,
        created_at=incident.created_at,
        updated_at=incident.updated_at,
        closed_at=incident.closed_at,
        alert_count=len(links),
        endpoint_ids=endpoint_ids,
        ai_summary=incident.ai_summary,
    )


def _incident_detail(db: Session, incident: Incident) -> IncidentDetailOut:
    links = db.scalars(
        select(IncidentAlert).where(IncidentAlert.incident_id == incident.id)
    ).all()
    alert_rows = []
    if links:
        alerts_by_id = {
            a.id: a
            for a in db.scalars(
                select(Alert).where(Alert.id.in_([link.alert_id for link in links]))
            ).all()
        }
        for link in links:
            alert = alerts_by_id.get(link.alert_id)
            if alert:
                alert_rows.append(
                    IncidentAlertOut(
                        alert_id=alert.id,
                        linked_at=link.linked_at,
                        reason=link.reason,
                        title=alert.title,
                        severity=alert.severity,
                        status=alert.status,
                        endpoint_id=alert.endpoint_id,
                    )
                )
    notes = db.scalars(
        select(InvestigationNote)
        .where(InvestigationNote.incident_id == incident.id)
        .order_by(InvestigationNote.created_at.asc())
    ).all()
    timeline = build_timeline(db, incident)
    base = _incident_out(db, incident)
    return IncidentDetailOut(
        **base.model_dump(),
        alerts=alert_rows,
        notes=[IncidentNoteOut.model_validate(n) for n in notes],
        technique_hypotheses=timeline["potential_techniques"],
    )


@router.get("/incidents", response_model=list[IncidentOut])
def list_incidents(
    _: User = Depends(require_permission("incidents:read")),
    db: Session = Depends(get_db),
    limit: int = Query(default=100, ge=1, le=500),
    status: str | None = Query(default=None, max_length=32),
    severity: str | None = Query(default=None, max_length=32),
) -> list[IncidentOut]:
    statement = select(Incident)
    if status:
        statement = statement.where(Incident.status == status)
    if severity:
        statement = statement.where(Incident.severity == severity)
    rows = db.scalars(statement.order_by(Incident.updated_at.desc()).limit(limit)).all()
    return [_incident_out(db, row) for row in rows]


@router.post("/incidents", response_model=IncidentDetailOut, status_code=201)
def create_incident(
    payload: IncidentCreate,
    request: Request,
    actor: User = Depends(require_permission("incidents:write")),
    db: Session = Depends(get_db),
) -> IncidentDetailOut:
    incident = Incident(
        title=payload.title.strip(),
        summary=payload.summary.strip(),
        status="open",
        severity=payload.severity,
        created_by_id=actor.id,
    )
    db.add(incident)
    db.flush()
    for alert_id in payload.alert_ids:
        alert = db.get(Alert, alert_id)
        if alert is None:
            raise BadRequestError("One or more alerts were not found.", details={"alert_id": str(alert_id)})
        db.add(
            IncidentAlert(
                incident_id=incident.id,
                alert_id=alert.id,
                linked_by_id=actor.id,
                reason="manual: linked on incident creation",
            )
        )
    record_audit(
        db,
        actor_type="user",
        actor_id=str(actor.id),
        action="incident.created",
        target_type="incident",
        target_id=str(incident.id),
        ip_address=client_ip(request),
        details={"title": incident.title, "alert_count": len(payload.alert_ids)},
        user_id=actor.id,
    )
    db.commit()
    db.refresh(incident)
    return _incident_detail(db, incident)


@router.get("/incidents/{incident_id}", response_model=IncidentDetailOut)
def get_incident(
    incident_id: uuid.UUID,
    _: User = Depends(require_permission("incidents:read")),
    db: Session = Depends(get_db),
) -> IncidentDetailOut:
    incident = db.get(Incident, incident_id)
    if incident is None:
        raise NotFoundError("Incident was not found.")
    return _incident_detail(db, incident)


@router.patch("/incidents/{incident_id}", response_model=IncidentDetailOut)
def update_incident(
    incident_id: uuid.UUID,
    payload: IncidentUpdate,
    request: Request,
    actor: User = Depends(require_permission("incidents:write")),
    db: Session = Depends(get_db),
) -> IncidentDetailOut:
    incident = db.get(Incident, incident_id)
    if incident is None:
        raise NotFoundError("Incident was not found.")
    changes: dict[str, object] = {}
    if payload.title is not None:
        incident.title = payload.title.strip()
        changes["title"] = incident.title
    if payload.summary is not None:
        incident.summary = payload.summary.strip()
        changes["summary"] = "updated"
    if payload.severity is not None:
        incident.severity = payload.severity
        changes["severity"] = payload.severity
    if payload.assigned_to_id is not None:
        assignee = db.get(User, payload.assigned_to_id)
        if assignee is None:
            raise BadRequestError("Assigned user was not found.")
        incident.assigned_to_id = assignee.id
        changes["assigned_to_id"] = str(assignee.id)
    if payload.status is not None and payload.status != incident.status:
        incident.status = payload.status
        changes["status"] = payload.status
        incident.closed_at = utcnow() if payload.status == "closed" else None
    if changes:
        incident.updated_at = utcnow()
        record_audit(
            db,
            actor_type="user",
            actor_id=str(actor.id),
            action="incident.updated",
            target_type="incident",
            target_id=str(incident.id),
            ip_address=client_ip(request),
            details={"changes": changes},
            user_id=actor.id,
        )
        db.commit()
        db.refresh(incident)
    return _incident_detail(db, incident)


@router.post("/incidents/{incident_id}/alerts", response_model=IncidentDetailOut)
def link_alert(
    incident_id: uuid.UUID,
    payload: IncidentLinkAlert,
    request: Request,
    actor: User = Depends(require_permission("incidents:write")),
    db: Session = Depends(get_db),
) -> IncidentDetailOut:
    incident = db.get(Incident, incident_id)
    if incident is None:
        raise NotFoundError("Incident was not found.")
    alert = db.get(Alert, payload.alert_id)
    if alert is None:
        raise NotFoundError("Alert was not found.")
    existing = db.scalar(
        select(IncidentAlert).where(
            IncidentAlert.incident_id == incident.id, IncidentAlert.alert_id == alert.id
        )
    )
    if existing is not None:
        raise BadRequestError("Alert is already linked to this incident.")
    db.add(
        IncidentAlert(
            incident_id=incident.id,
            alert_id=alert.id,
            linked_by_id=actor.id,
            reason=payload.reason,
        )
    )
    if SEVERITY_RANK.get(alert.severity, 0) > SEVERITY_RANK.get(incident.severity, 0):
        incident.severity = alert.severity
    incident.updated_at = utcnow()
    record_audit(
        db,
        actor_type="user",
        actor_id=str(actor.id),
        action="incident.alert_linked",
        target_type="incident",
        target_id=str(incident.id),
        ip_address=client_ip(request),
        details={"alert_id": str(alert.id), "reason": payload.reason},
        user_id=actor.id,
    )
    db.commit()
    db.refresh(incident)
    return _incident_detail(db, incident)


@router.delete("/incidents/{incident_id}/alerts/{alert_id}", response_model=IncidentDetailOut)
def unlink_alert(
    incident_id: uuid.UUID,
    alert_id: uuid.UUID,
    request: Request,
    actor: User = Depends(require_permission("incidents:write")),
    db: Session = Depends(get_db),
) -> IncidentDetailOut:
    incident = db.get(Incident, incident_id)
    if incident is None:
        raise NotFoundError("Incident was not found.")
    link = db.scalar(
        select(IncidentAlert).where(
            IncidentAlert.incident_id == incident.id, IncidentAlert.alert_id == alert_id
        )
    )
    if link is None:
        raise NotFoundError("Alert link was not found.")
    db.delete(link)
    incident.updated_at = utcnow()
    record_audit(
        db,
        actor_type="user",
        actor_id=str(actor.id),
        action="incident.alert_unlinked",
        target_type="incident",
        target_id=str(incident.id),
        ip_address=client_ip(request),
        details={"alert_id": str(alert_id)},
        user_id=actor.id,
    )
    db.commit()
    db.refresh(incident)
    return _incident_detail(db, incident)


@router.post("/incidents/{incident_id}/notes", response_model=IncidentNoteOut, status_code=201)
def add_note(
    incident_id: uuid.UUID,
    payload: IncidentNoteCreate,
    request: Request,
    actor: User = Depends(require_permission("incidents:write")),
    db: Session = Depends(get_db),
) -> IncidentNoteOut:
    incident = db.get(Incident, incident_id)
    if incident is None:
        raise NotFoundError("Incident was not found.")
    note = InvestigationNote(
        incident_id=incident.id,
        author_id=actor.id,
        author_email=actor.email,
        content=payload.content.strip(),
    )
    db.add(note)
    incident.updated_at = utcnow()
    record_audit(
        db,
        actor_type="user",
        actor_id=str(actor.id),
        action="incident.note_added",
        target_type="incident",
        target_id=str(incident.id),
        ip_address=client_ip(request),
        details={"note_id": None},
        user_id=actor.id,
    )
    db.commit()
    db.refresh(note)
    return IncidentNoteOut.model_validate(note)


@router.get("/incidents/{incident_id}/timeline", response_model=IncidentTimelineOut)
def get_timeline(
    incident_id: uuid.UUID,
    _: User = Depends(require_permission("incidents:read")),
    db: Session = Depends(get_db),
) -> IncidentTimelineOut:
    incident = db.get(Incident, incident_id)
    if incident is None:
        raise NotFoundError("Incident was not found.")
    return IncidentTimelineOut(**build_timeline(db, incident))


@router.post("/incidents/{incident_id}/analyze", response_model=AiAnalysisOut)
def analyze_incident(
    incident_id: uuid.UUID,
    request: Request,
    actor: User = Depends(require_permission("ai:use")),
    db: Session = Depends(get_db),
) -> AiAnalysisOut:
    incident = db.get(Incident, incident_id)
    if incident is None:
        raise NotFoundError("Incident was not found.")
    record = ai_service.analyze_incident(db, request.app.state.settings, incident)
    record_audit(
        db,
        actor_type="user",
        actor_id=str(actor.id),
        action="ai.incident_analysis",
        target_type="incident",
        target_id=str(incident.id),
        ip_address=client_ip(request),
        details={"status": record.status, "model": record.model, "analysis_id": str(record.id)},
        user_id=actor.id,
    )
    db.commit()
    return AiAnalysisOut.model_validate(record)


@router.post("/incidents/{incident_id}/reports", response_model=ReportOut, status_code=201)
def create_report(
    incident_id: uuid.UUID,
    payload: ReportGenerateRequest,
    request: Request,
    actor: User = Depends(require_permission("reports:write")),
    db: Session = Depends(get_db),
) -> ReportOut:
    incident = db.get(Incident, incident_id)
    if incident is None:
        raise NotFoundError("Incident was not found.")
    report = generate_report(
        db,
        incident,
        generated_by_id=actor.id,
        title=payload.title,
        include_ai=payload.include_ai,
    )
    record_audit(
        db,
        actor_type="user",
        actor_id=str(actor.id),
        action="report.generated",
        target_type="report",
        target_id=str(report.id),
        ip_address=client_ip(request),
        details={"incident_id": str(incident.id), "version": report.version},
        user_id=actor.id,
    )
    db.commit()
    return ReportOut.model_validate(report)


@router.get("/incidents/{incident_id}/reports", response_model=list[ReportSummaryOut])
def list_incident_reports(
    incident_id: uuid.UUID,
    _: User = Depends(require_permission("reports:read")),
    db: Session = Depends(get_db),
) -> list[ReportSummaryOut]:
    if db.get(Incident, incident_id) is None:
        raise NotFoundError("Incident was not found.")
    rows = db.scalars(
        select(Report).where(Report.incident_id == incident_id).order_by(Report.version.desc())
    ).all()
    return [ReportSummaryOut.model_validate(row) for row in rows]


@router.get("/reports", response_model=list[ReportSummaryOut])
def list_reports(
    _: User = Depends(require_permission("reports:read")),
    db: Session = Depends(get_db),
    limit: int = Query(default=100, ge=1, le=500),
) -> list[ReportSummaryOut]:
    rows = db.scalars(select(Report).order_by(Report.created_at.desc()).limit(limit)).all()
    return [ReportSummaryOut.model_validate(row) for row in rows]


@router.get("/reports/{report_id}", response_model=ReportOut)
def get_report(
    report_id: uuid.UUID,
    _: User = Depends(require_permission("reports:read")),
    db: Session = Depends(get_db),
) -> ReportOut:
    report = db.get(Report, report_id)
    if report is None:
        raise NotFoundError("Report was not found.")
    return ReportOut.model_validate(report)


@router.get("/reports/{report_id}/export")
def export_report(
    report_id: uuid.UUID,
    format: str = Query(default="markdown", pattern="^(markdown|json)$"),
    _: User = Depends(require_permission("reports:read")),
    db: Session = Depends(get_db),
) -> Response:
    report = db.get(Report, report_id)
    if report is None:
        raise NotFoundError("Report was not found.")
    safe_name = f"tecxe-report-{report.incident_id}-v{report.version}"
    if format == "json":
        import json

        return Response(
            content=json.dumps(report.content, indent=2, default=str),
            media_type="application/json",
            headers={"Content-Disposition": f'attachment; filename="{safe_name}.json"'},
        )
    return PlainTextResponse(
        content=report.markdown,
        media_type="text/markdown",
        headers={"Content-Disposition": f'attachment; filename="{safe_name}.md"'},
    )
