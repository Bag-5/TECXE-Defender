"""OpenRouter AI investigation service (Phases 19-20, 21 AI-assisted hypotheses).

AI is optional and advisory: deterministic detection/alerting always runs first,
and any provider failure is stored on the analysis record without interrupting
detection, ingestion, or incident handling.
"""

from __future__ import annotations

import json
import re
import time
import uuid
from typing import Any

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from tecxe_api.core.config import Settings
from tecxe_api.core.errors import ServiceUnavailableError
from tecxe_api.core.logging import get_logger
from tecxe_api.db.base import as_utc, utcnow
from tecxe_api.models import (
    AiAnalysis,
    Alert,
    Endpoint,
    Event,
    EventRelationship,
    Incident,
    IncidentAlert,
    InvestigationNote,
)

logger = get_logger(__name__)

PROMPT_VERSION = "1.0"
_MAX_PROMPT_CHARS = 24_000
_MAX_RESULT_FIELD_CHARS = 4_000

_SYSTEM_PROMPT = (
    "You are a defensive security analyst assistant inside TECXE-Defender, an EDR platform. "
    "Analyze ONLY the supplied evidence bundle. Never invent hosts, users, commands, hashes, "
    "IP addresses, or events that are not in the evidence. Clearly separate confirmed "
    "observations from assumptions and hypotheses. References to evidence must use the exact "
    "event_id, record_id, rule_id, detection id, alert id, or incident id present in the bundle. "
    "AI output is advisory and never executes actions. "
    "Respond with a single JSON object and nothing else, using exactly these keys: "
    "summary (string), what_happened (string), why_detected (string), "
    "evidence_referenced (array of strings), possible_risks (array of strings), "
    "investigation_steps (array of strings), assumptions (array of strings), "
    "confidence_notes (string), recommended_containment (array of strings)."
)

_RESULT_STRING_FIELDS = (
    "summary",
    "what_happened",
    "why_detected",
    "confidence_notes",
)
_RESULT_LIST_FIELDS = (
    "evidence_referenced",
    "possible_risks",
    "investigation_steps",
    "assumptions",
    "recommended_containment",
)


def _truncate(value: Any, limit: int) -> str:
    text = value if isinstance(value, str) else json.dumps(value, default=str)
    return text if len(text) <= limit else text[:limit] + "...[truncated]"


def _bundle_event(event: Event) -> dict[str, Any]:
    return {
        "record_id": str(event.id),
        "event_id": event.event_id,
        "event_type": event.event_type,
        "source": event.source,
        "category": event.category,
        "occurred_at": as_utc(event.occurred_at).isoformat(),
        "payload": event.payload,
    }


def _events_for_alert(db: Session, alert: Alert) -> list[Event]:
    ids: list[uuid.UUID] = []
    for raw in alert.event_ids or []:
        try:
            ids.append(uuid.UUID(str(raw)))
        except (ValueError, TypeError):
            continue
    if not ids:
        return []
    return db.scalars(
        select(Event).where(Event.id.in_(ids)).order_by(Event.occurred_at.asc()).limit(20)
    ).all()


def build_alert_bundle(db: Session, alert: Alert) -> dict[str, Any]:
    endpoint = db.get(Endpoint, alert.endpoint_id)
    events = _events_for_alert(db, alert)
    event_db_ids = {e.id for e in events}
    relationships = (
        db.scalars(
            select(EventRelationship)
            .where(
                (EventRelationship.source_event_id.in_(event_db_ids))
                | (EventRelationship.target_event_id.in_(event_db_ids))
            )
            .limit(50)
        ).all()
        if event_db_ids
        else []
    )
    return {
        "bundle_type": "alert",
        "alert": {
            "id": str(alert.id),
            "title": alert.title,
            "description": alert.description,
            "category": alert.category,
            "rule_id": alert.rule_id,
            "severity": alert.severity,
            "confidence": alert.confidence,
            "status": alert.status,
            "recommended_action": alert.recommended_action,
            "techniques": alert.techniques,
            "evidence": alert.evidence,
        },
        "endpoint": {
            "id": str(endpoint.id) if endpoint else None,
            "hostname": endpoint.hostname if endpoint else None,
            "os_name": endpoint.os_name if endpoint else None,
            "os_version": endpoint.os_version if endpoint else None,
        }
        if endpoint
        else None,
        "events": [_bundle_event(e) for e in events],
        "relationships": [
            {
                "source_event_id": str(r.source_event_id),
                "target_event_id": str(r.target_event_id),
                "relationship": r.relationship,
                "basis": r.basis,
                "confidence": r.confidence,
                "evidence": r.evidence,
            }
            for r in relationships
        ],
        "instructions": (
            "Explain what happened, why the deterministic rule fired, what evidence exists, "
            "possible risks, and suggested next investigation steps. Mark speculation as assumptions."
        ),
    }


def build_incident_bundle(db: Session, incident: Incident) -> dict[str, Any]:
    links = db.scalars(
        select(IncidentAlert).where(IncidentAlert.incident_id == incident.id)
    ).all()
    alert_ids = [link.alert_id for link in links]
    alerts = (
        db.scalars(select(Alert).where(Alert.id.in_(alert_ids)).order_by(Alert.created_at.asc())).all()
        if alert_ids
        else []
    )
    event_db_ids: set[uuid.UUID] = set()
    endpoint_ids: set[uuid.UUID] = set()
    for alert in alerts:
        endpoint_ids.add(alert.endpoint_id)
        for raw in alert.event_ids or []:
            try:
                event_db_ids.add(uuid.UUID(str(raw)))
            except (ValueError, TypeError):
                continue
    events = (
        db.scalars(
            select(Event)
            .where(Event.id.in_(event_db_ids))
            .order_by(Event.occurred_at.asc())
            .limit(120)
        ).all()
        if event_db_ids
        else []
    )
    endpoints = (
        db.scalars(select(Endpoint).where(Endpoint.id.in_(endpoint_ids))).all()
        if endpoint_ids
        else []
    )
    relationships = (
        db.scalars(
            select(EventRelationship)
            .where(
                (EventRelationship.source_event_id.in_(event_db_ids))
                | (EventRelationship.target_event_id.in_(event_db_ids))
            )
            .limit(100)
        ).all()
        if event_db_ids
        else []
    )
    notes = db.scalars(
        select(InvestigationNote)
        .where(InvestigationNote.incident_id == incident.id)
        .order_by(InvestigationNote.created_at.asc())
        .limit(50)
    ).all()
    return {
        "bundle_type": "incident",
        "incident": {
            "id": str(incident.id),
            "title": incident.title,
            "summary": incident.summary,
            "status": incident.status,
            "severity": incident.severity,
            "created_at": as_utc(incident.created_at).isoformat(),
        },
        "endpoints": [
            {
                "id": str(e.id),
                "hostname": e.hostname,
                "os_name": e.os_name,
                "os_version": e.os_version,
            }
            for e in endpoints
        ],
        "alerts": [
            {
                "id": str(a.id),
                "title": a.title,
                "description": a.description,
                "rule_id": a.rule_id,
                "severity": a.severity,
                "confidence": a.confidence,
                "status": a.status,
                "techniques": a.techniques,
                "recommended_action": a.recommended_action,
                "event_ids": a.event_ids,
            }
            for a in alerts
        ],
        "events": [_bundle_event(e) for e in events],
        "relationships": [
            {
                "source_event_id": str(r.source_event_id),
                "target_event_id": str(r.target_event_id),
                "relationship": r.relationship,
                "basis": r.basis,
                "confidence": r.confidence,
                "evidence": r.evidence,
            }
            for r in relationships[:100]
        ],
        "investigation_notes": [
            {"author": n.author_email, "content": n.content, "created_at": as_utc(n.created_at).isoformat()}
            for n in notes
        ],
        "instructions": (
            "Produce an evidence-grounded incident analysis: what happened, why the rules fired, "
            "evidence references, possible risks, next investigation steps, assumptions, and "
            "recommended containment. Clearly label hypotheses."
        ),
    }


def _extract_json(text: str) -> dict[str, Any] | None:
    if not text:
        return None
    cleaned = text.strip()
    cleaned = re.sub(r"^```(?:json)?\s*", "", cleaned, flags=re.IGNORECASE)
    cleaned = re.sub(r"\s*```$", "", cleaned)
    try:
        parsed = json.loads(cleaned)
        if isinstance(parsed, dict):
            return parsed
    except json.JSONDecodeError:
        pass
    start = cleaned.find("{")
    end = cleaned.rfind("}")
    if start != -1 and end > start:
        try:
            parsed = json.loads(cleaned[start : end + 1])
            if isinstance(parsed, dict):
                return parsed
        except json.JSONDecodeError:
            return None
    return None


def _normalize_result(raw: dict[str, Any]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for field in _RESULT_STRING_FIELDS:
        value = raw.get(field, "")
        result[field] = _truncate(value, _MAX_RESULT_FIELD_CHARS) if value else ""
    for field in _RESULT_LIST_FIELDS:
        value = raw.get(field, [])
        if isinstance(value, str):
            value = [value] if value.strip() else []
        if not isinstance(value, list):
            value = []
        result[field] = [
            _truncate(item, 600) for item in value[:12] if isinstance(item, (str, int, float))
        ]
    result["advisory"] = True
    result["ai_generated"] = True
    return result


def _bundle_reference_ids(bundle: dict[str, Any]) -> set[str]:
    """Collect only the identifier types the analysis contract permits citing."""
    references: set[str] = set()
    reference_keys = {
        "event_id",
        "record_id",
        "event_ids",
        "rule_id",
        "detection_id",
        "alert_id",
        "incident_id",
    }

    def visit(value: Any, *, parent_key: str | None = None) -> None:
        if isinstance(value, dict):
            for key, child in value.items():
                if key in reference_keys:
                    values = child if isinstance(child, list) else [child]
                    references.update(str(item) for item in values if isinstance(item, (str, int)))
                elif key == "id" and parent_key in {"alert", "incident"}:
                    if isinstance(child, (str, int)):
                        references.add(str(child))
                visit(child, parent_key=key)
        elif isinstance(value, list):
            for child in value:
                visit(child, parent_key=parent_key)

    visit(bundle)
    return references


def _check_evidence_references(result: dict[str, Any], bundle: dict[str, Any]) -> None:
    """Do not present model-invented identifiers as linked evidence."""
    allowed = _bundle_reference_ids(bundle)
    supplied = result.get("evidence_referenced", [])
    result["evidence_referenced"] = [reference for reference in supplied if reference in allowed]
    result["unverified_evidence_references"] = [
        reference for reference in supplied if reference not in allowed
    ]


def _call_openrouter(
    settings: Settings,
    messages: list[dict[str, str]],
    model: str,
) -> tuple[str | None, str | None, int | None]:
    """Returns (content, error, status_code). Never raises for provider errors."""
    url = settings.openrouter_base_url.rstrip("/") + "/chat/completions"
    headers = {
        "Authorization": f"Bearer {settings.openrouter_key}",
        "Content-Type": "application/json",
        "HTTP-Referer": settings.openrouter_app_url,
        "X-Title": settings.openrouter_app_title,
    }
    body = {
        "model": model,
        "messages": messages,
        "temperature": 0.1,
        "max_tokens": settings.openrouter_max_tokens,
    }
    try:
        with httpx.Client(timeout=settings.openrouter_timeout_seconds) as client:
            response = client.post(url, headers=headers, json=body)
    except httpx.TimeoutException:
        return None, "provider request timed out", None
    except httpx.HTTPError as exc:
        return None, f"provider request failed: {type(exc).__name__}", None

    if response.status_code == 429:
        return None, "provider rate limited the request (HTTP 429)", 429
    if response.status_code == 401 or response.status_code == 403:
        return None, f"provider rejected credentials (HTTP {response.status_code})", response.status_code
    if response.status_code >= 500:
        return None, f"provider returned HTTP {response.status_code}", response.status_code
    if response.status_code >= 400:
        # Some models reject parameters such as max_tokens; surface as retryable with fallback.
        return None, f"provider returned HTTP {response.status_code}", response.status_code
    try:
        data = response.json()
        content = data["choices"][0]["message"]["content"]
        if not isinstance(content, str) or not content.strip():
            return None, "provider returned an empty response", response.status_code
        return content, None, response.status_code
    except (KeyError, IndexError, TypeError, ValueError):
        return None, "provider response was malformed", response.status_code


def _select_models(settings: Settings) -> list[str]:
    models = [settings.openrouter_primary_model]
    if settings.openrouter_fallback_model and settings.openrouter_fallback_model != settings.openrouter_primary_model:
        models.append(settings.openrouter_fallback_model)
    return models


def run_analysis(
    db: Session,
    settings: Settings,
    *,
    target_type: str,
    target_id: uuid.UUID,
    bundle: dict[str, Any],
    actor_id: str | None = None,
) -> AiAnalysis:
    """Run structured analysis against primary then fallback model. Persists the record."""
    if not settings.openrouter_enabled:
        raise ServiceUnavailableError(
            "AI integration is not configured.",
            details={"reason": "openrouter_not_configured"},
        )

    bundle_text = _truncate(json.dumps(bundle, default=str), _MAX_PROMPT_CHARS)
    messages = [
        {"role": "system", "content": _SYSTEM_PROMPT},
        {"role": "user", "content": f"Evidence bundle (JSON):\n{bundle_text}"},
    ]
    started = time.perf_counter()
    record = AiAnalysis(
        target_type=target_type,
        target_id=target_id,
        status="error",
        model=None,
        primary_model=settings.openrouter_primary_model,
        fallback_used=False,
        prompt_version=PROMPT_VERSION,
        result=None,
        error=None,
        created_at=utcnow(),
    )

    errors: list[str] = []
    models = _select_models(settings)
    for index, model in enumerate(models):
        content, error, status_code = _call_openrouter(settings, messages, model)
        if error is None and content is not None:
            parsed = _extract_json(content)
            if parsed is not None:
                record.status = "success"
                record.model = model
                record.fallback_used = index > 0
                record.result = _normalize_result(parsed)
                _check_evidence_references(record.result, bundle)
                record.error = None
                break
            errors.append(f"{model}: response was not valid JSON")
            continue
        errors.append(f"{model}: {error}")
        # Only fall back when the failure may be model-specific; auth failure is terminal.
        if status_code in (401, 403):
            break

    if record.status != "success":
        record.error = "; ".join(errors)[:1000]
        record.fallback_used = len(models) > 1 and len(errors) >= 2
    record.latency_ms = round((time.perf_counter() - started) * 1000.0, 2)
    db.add(record)
    db.flush()

    if record.status == "success" and record.result is not None:
        if target_type == "alert":
            alert = db.get(Alert, target_id)
            if alert is not None:
                alert.ai_analysis = record.result
                alert.ai_model = record.model
        elif target_type == "incident":
            incident = db.get(Incident, target_id)
            if incident is not None:
                incident.ai_summary = record.result
    db.commit()
    db.refresh(record)
    logger.info(
        "ai analysis completed",
        extra={
            "event": "ai_analysis",
            "target_type": target_type,
            "status": record.status,
            "model": record.model,
            "fallback_used": record.fallback_used,
            "latency_ms": record.latency_ms,
        },
    )
    return record


def analyze_alert(db: Session, settings: Settings, alert: Alert) -> AiAnalysis:
    bundle = build_alert_bundle(db, alert)
    return run_analysis(db, settings, target_type="alert", target_id=alert.id, bundle=bundle)


def analyze_incident(db: Session, settings: Settings, incident: Incident) -> AiAnalysis:
    bundle = build_incident_bundle(db, incident)
    return run_analysis(db, settings, target_type="incident", target_id=incident.id, bundle=bundle)
