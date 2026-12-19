"""Phases 71-74: AI triage assistant, NL-to-query, incident draft reports, eval."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Request
from fastapi.responses import Response
from sqlalchemy.orm import Session

from tecxe_api.api.deps import client_ip, get_db, require_permission
from tecxe_api.models import Alert, Incident, Report, User
from tecxe_api.schemas.enterprise import AiReportRequest, AiTriageRequest, ChatRequest, NlQueryRequest
from tecxe_api.services import ai_ops
from tecxe_api.services.audit import record_audit
from tecxe_api.services.tenancy import ensure_tenant, tenant_of

router = APIRouter(prefix="/ai", tags=["ai-ops"])


@router.post("/triage")
def triage_alert(
    payload: AiTriageRequest,
    request: Request,
    actor: User = Depends(require_permission("ai:use")),
    db: Session = Depends(get_db),
) -> dict:
    tenant_id = tenant_of(actor)
    alert = ensure_tenant(db.get(Alert, payload.alert_id), tenant_id, "Alert")
    result = ai_ops.triage_alert(db, request.app.state.settings, alert)
    record_audit(
        db,
        actor_type="user",
        actor_id=str(actor.id),
        action="ai.alert_triage",
        target_type="alert",
        target_id=str(alert.id),
        ip_address=client_ip(request),
        details={"likelihood": result.get("likelihood"), "score": result.get("score")},
        user_id=actor.id,
        tenant_id=tenant_id,
    )
    db.commit()
    return result


@router.get("/triage/{alert_id}")
def get_latest_triage(
    alert_id: uuid.UUID,
    actor: User = Depends(require_permission("ai:use")),
    db: Session = Depends(get_db),
) -> dict:
    tenant_id = tenant_of(actor)
    ensure_tenant(db.get(Alert, alert_id), tenant_id, "Alert")
    row = ai_ops.latest_triage(db, alert_id)
    if row is None:
        return {"alert_id": str(alert_id), "result": None}
    return {
        "alert_id": str(alert_id),
        "id": str(row.id),
        "status": row.status,
        "model": row.model,
        "created_at": row.created_at.isoformat() if row.created_at else None,
        "result": row.result,
    }


@router.post("/nl-query")
def natural_language_query(
    payload: NlQueryRequest,
    request: Request,
    actor: User = Depends(require_permission("ai:use")),
    db: Session = Depends(get_db),
) -> dict:
    result = ai_ops.nl_to_query(request.app.state.settings, payload.question)
    record_audit(
        db,
        actor_type="user",
        actor_id=str(actor.id),
        action="ai.nl_query_drafted",
        target_type="query",
        target_id=None,
        ip_address=client_ip(request),
        details={"question": payload.question[:200], "query": result.get("query", "")[:500]},
        user_id=actor.id,
        tenant_id=tenant_of(actor),
    )
    db.commit()
    return result


def _incident_for(db: Session, incident_id: uuid.UUID, tenant_id: str) -> Incident:
    return ensure_tenant(db.get(Incident, incident_id), tenant_id, "Incident")


@router.post("/incidents/{incident_id}/report", status_code=201)
def draft_report(
    incident_id: uuid.UUID,
    payload: AiReportRequest,
    request: Request,
    actor: User = Depends(require_permission("ai:use")),
    db: Session = Depends(get_db),
) -> dict:
    tenant_id = tenant_of(actor)
    incident = _incident_for(db, incident_id, tenant_id)
    report = ai_ops.draft_incident_report(
        db, request.app.state.settings, incident, actor, use_ai=payload.use_ai
    )
    record_audit(
        db,
        actor_type="user",
        actor_id=str(actor.id),
        action="ai.incident_report_drafted",
        target_type="report",
        target_id=str(report.id),
        ip_address=client_ip(request),
        details={"incident_id": str(incident.id), "version": report.version},
        user_id=actor.id,
        tenant_id=tenant_id,
    )
    db.commit()
    return {
        "id": str(report.id),
        "incident_id": str(report.incident_id),
        "title": report.title,
        "version": report.version,
        "content": report.content,
        "markdown": report.markdown,
        "created_at": report.created_at.isoformat() if report.created_at else None,
    }


@router.get("/reports/{report_id}/pdf")
def report_pdf(
    report_id: uuid.UUID,
    actor: User = Depends(require_permission("reports:read")),
    db: Session = Depends(get_db),
) -> Response:
    tenant_id = tenant_of(actor)
    report = db.get(Report, report_id)
    if report is None:
        from tecxe_api.core.errors import NotFoundError

        raise NotFoundError("Report was not found.")
    _incident_for(db, report.incident_id, tenant_id)
    pdf_bytes = ai_ops.report_pdf(report)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="incident-report-{report.id}.pdf"'},
    )


@router.get("/guardrails")
def guardrails(_: User = Depends(require_permission("ai:use"))) -> dict:
    return ai_ops.guardrail_self_test()


@router.post("/eval")
def run_eval(
    request: Request,
    actor: User = Depends(require_permission("ai:configure")),
    db: Session = Depends(get_db),
) -> dict:
    result = ai_ops.run_eval(request.app.state.settings)
    record_audit(
        db,
        actor_type="user",
        actor_id=str(actor.id),
        action="ai.eval_run",
        target_type="ai_eval",
        target_id=None,
        ip_address=client_ip(request),
        details={
            "guardrails_ok": result["guardrails"]["ok"],
            "ran": result["ai_eval"]["ran"],
            "cases": result["ai_eval"].get("cases"),
        },
        user_id=actor.id,
        tenant_id=tenant_of(actor),
    )
    db.commit()
    return result


@router.post("/chat")
def chat_assistant(
    payload: ChatRequest,
    request: Request,
    actor: User = Depends(require_permission("ai:use")),
    db: Session = Depends(get_db),
) -> dict:
    """Floating help widget: plain-English product help. Advisory only."""
    result = ai_ops.chat_answer(
        request.app.state.settings,
        payload.message,
        page=payload.page,
        role=getattr(actor, "role", None),
        history=[m.model_dump() for m in payload.messages],
    )
    record_audit(
        db,
        actor_type="user",
        actor_id=str(actor.id),
        action="ai.chat_asked",
        target_type="chat",
        target_id=None,
        ip_address=client_ip(request),
        details={
            "page": (payload.page or "")[:200],
            "model": result.get("model"),
            "fallback_used": result.get("fallback_used"),
        },
        user_id=actor.id,
        tenant_id=tenant_of(actor),
    )
    db.commit()
    return result

