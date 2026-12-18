"""Phase 67: SOAR playbooks as versioned YAML with approval gates and dry-run.

A playbook definition is a mapping with a bounded ``steps`` list. Each step has
a ``type`` from a fixed catalog:

* ``enrich``      - gather deterministic context about the alert/incident
* ``notify``      - send a message to notification channels
* ``respond``     - request a response action (Phase 26 flow, L2 needs approval)
* ``collect``     - request a forensic collection (Phase 63 approval flow)
* ``approval``    - pause the run until an operator approves continuation
* ``note``        - add an investigation note to an incident
* ``contain_host``- convenience for isolate_host response request

Live response/contain steps are marked as approval gates when the target action
is destructive. Dry-run mode never calls external services; it records the plan.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

import yaml
from sqlalchemy import select
from sqlalchemy.orm import Session

from tecxe_api.core.config import Settings
from tecxe_api.core.errors import BadRequestError, ConflictError, NotFoundError
from tecxe_api.db.base import as_utc, utcnow
from tecxe_api.models import (
    Alert,
    Endpoint,
    ForensicCollection,
    Incident,
    InvestigationNote,
    NotificationChannel,
    Playbook,
    PlaybookRun,
    PlaybookVersion,
    ResponseAction,
)
from tecxe_api.services import notifications
from tecxe_api.services.audit import record_audit
from tecxe_api.services.forensics import MAX_ARTIFACTS_PER_COLLECTION, ALLOWED_ARTIFACTS, request_collection
from tecxe_api.services.response import ACTION_SPECS, request_action

PLAYBOOK_STATUSES = ("draft", "active", "disabled")
STEP_TYPES = ("enrich", "notify", "respond", "collect", "approval", "note", "contain_host")
MAX_STEPS = 25
MAX_YAML_BYTES = 32_768
DESTRUCTIVE_ACTIONS = frozenset(
    {
        "terminate_process",
        "quarantine_file",
        "disable_user_account",
        "block_network_connection",
        "disable_scheduled_task",
        "disable_service",
        "isolate_host",
        "kill_process_tree",
        "delete_persistence_entry",
        "block_file_hash",
    }
)


def parse_definition(definition: dict[str, Any] | str) -> dict[str, Any]:
    if isinstance(definition, str):
        raw = definition.encode("utf-8")
        if len(raw) > MAX_YAML_BYTES:
            raise BadRequestError("Playbook YAML exceeds the size limit.")
        try:
            parsed = yaml.safe_load(definition)
        except yaml.YAMLError as exc:
            raise BadRequestError("Playbook YAML could not be parsed.", details={"error": str(exc)[:200]}) from None
        if not isinstance(parsed, dict):
            raise BadRequestError("Playbook YAML must define a mapping with a 'steps' list.")
        definition = parsed
    if not isinstance(definition, dict):
        raise BadRequestError("Playbook definition must be an object.")
    steps = definition.get("steps")
    if not isinstance(steps, list) or not steps:
        raise BadRequestError("Playbook definition requires a non-empty 'steps' list.")
    if len(steps) > MAX_STEPS:
        raise BadRequestError(f"Playbook is limited to {MAX_STEPS} steps.")
    clean_steps: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for index, raw_step in enumerate(steps):
        if not isinstance(raw_step, dict):
            raise BadRequestError("Each playbook step must be an object.", details={"step": index})
        step_type = raw_step.get("type")
        if step_type not in STEP_TYPES:
            raise BadRequestError(
                "Unsupported playbook step type.",
                details={"step": index, "allowed": list(STEP_TYPES)},
            )
        step_id = str(raw_step.get("id") or f"step_{index + 1}")[:40]
        if step_id in seen_ids:
            raise BadRequestError("Duplicate playbook step id.", details={"id": step_id})
        seen_ids.add(step_id)
        step: dict[str, Any] = {"id": step_id, "type": step_type}
        name = str(raw_step.get("name") or "").strip()[:120]
        if name:
            step["name"] = name
        if step_type == "enrich":
            fields = raw_step.get("fields")
            if fields is not None:
                if not isinstance(fields, list) or len(fields) > 20:
                    raise BadRequestError("enrich 'fields' must be a list of up to 20 strings.")
                step["fields"] = [str(f)[:60] for f in fields]
        elif step_type == "notify":
            channel_ids = raw_step.get("channel_ids") or []
            if not isinstance(channel_ids, list) or len(channel_ids) > 20:
                raise BadRequestError("notify 'channel_ids' must be a list of up to 20 ids.")
            step["channel_ids"] = [str(c)[:64] for c in channel_ids]
            step["subject"] = str(raw_step.get("subject") or "")[:200]
            step["body"] = str(raw_step.get("body") or "")[:2000]
        elif step_type == "note":
            content = str(raw_step.get("content") or "").strip()
            if not content or len(content) > 2000:
                raise BadRequestError("note step requires 'content' (<= 2000 chars).")
            step["content"] = content
        elif step_type == "collect":
            artifacts = raw_step.get("artifacts") or []
            if not isinstance(artifacts, list) or not artifacts or len(artifacts) > MAX_ARTIFACTS_PER_COLLECTION:
                raise BadRequestError("collect step requires an 'artifacts' list.")
            invalid = sorted(set(str(a) for a in artifacts) - set(ALLOWED_ARTIFACTS))
            if invalid:
                raise BadRequestError("Unsupported forensic artifact type in playbook.", details={"unsupported": invalid})
            step["artifacts"] = [str(a) for a in artifacts]
            step["reason"] = str(raw_step.get("reason") or "Requested by playbook")[:500]
            step["requires_approval"] = True
        elif step_type in ("respond", "contain_host"):
            action_type = "isolate_host" if step_type == "contain_host" else str(raw_step.get("action_type") or "")
            if action_type not in ACTION_SPECS:
                raise BadRequestError("Unknown response action type in playbook.", details={"action_type": action_type[:60]})
            if ACTION_SPECS[action_type].response_level == 3:
                raise BadRequestError("Level 3 actions cannot be automated by playbooks.")
            params = raw_step.get("parameters") or {}
            if not isinstance(params, dict):
                raise BadRequestError("respond step 'parameters' must be an object.")
            step["action_type"] = action_type
            step["parameters"] = params
            step["justification"] = str(raw_step.get("justification") or "Playbook response step")[:500]
            # Destructive actions always carry a human approval gate.
            step["requires_approval"] = action_type in DESTRUCTIVE_ACTIONS or bool(raw_step.get("requires_approval"))
        elif step_type == "approval":
            step["message"] = str(raw_step.get("message") or "Analyst approval required")[:500]
            step["requires_approval"] = True
        clean_steps.append(step)
    return {"steps": clean_steps}


def validate_trigger(trigger: dict[str, Any] | None) -> dict[str, Any]:
    if not trigger:
        return {}
    if not isinstance(trigger, dict):
        raise BadRequestError("Playbook trigger must be an object.")
    clean: dict[str, Any] = {}
    if "severities" in trigger:
        sevs = trigger["severities"]
        if not isinstance(sevs, list) or len(sevs) > 10:
            raise BadRequestError("trigger.severities must be a list.")
        clean["severities"] = [str(s)[:32] for s in sevs]
    if "categories" in trigger:
        cats = trigger["categories"]
        if not isinstance(cats, list) or len(cats) > 20:
            raise BadRequestError("trigger.categories must be a list.")
        clean["categories"] = [str(c)[:64] for c in cats]
    if "rule_ids" in trigger:
        rules = trigger["rule_ids"]
        if not isinstance(rules, list) or len(rules) > 50:
            raise BadRequestError("trigger.rule_ids must be a list.")
        clean["rule_ids"] = [str(r)[:120] for r in rules]
    if "min_confidence" in trigger:
        try:
            value = int(trigger["min_confidence"])
        except (TypeError, ValueError):
            raise BadRequestError("trigger.min_confidence must be an integer.") from None
        clean["min_confidence"] = max(0, min(100, value))
    return clean


def create_playbook(
    db: Session, *, tenant_id: str, actor: Any, name: str, description: str,
    definition: dict[str, Any] | str, trigger: dict[str, Any] | None, ip_address: str | None,
) -> Playbook:
    name = name.strip()[:100]
    if not name:
        raise BadRequestError("Playbook name is required.")
    existing = db.scalar(select(Playbook).where(Playbook.tenant_id == tenant_id, Playbook.name == name))
    if existing is not None:
        raise ConflictError("A playbook with that name already exists.")
    clean_def = parse_definition(definition)
    clean_trigger = validate_trigger(trigger)
    now = utcnow()
    playbook = Playbook(
        tenant_id=tenant_id, name=name, description=description[:2000], status="draft",
        current_version=1, definition=clean_def, trigger=clean_trigger,
        created_by_id=getattr(actor, "id", None), created_at=now, updated_at=now,
    )
    db.add(playbook)
    db.flush()
    db.add(
        PlaybookVersion(
            playbook_id=playbook.id, version=1, definition=clean_def, change_note="initial version",
            created_by_id=getattr(actor, "id", None),
        )
    )
    record_audit(
        db, actor_type="user", actor_id=str(getattr(actor, "id", "system")), action="playbook.created",
        target_type="playbook", target_id=str(playbook.id), ip_address=ip_address,
        details={"name": name, "steps": len(clean_def["steps"])}, user_id=getattr(actor, "id", None),
        tenant_id=tenant_id,
    )
    db.commit()
    db.refresh(playbook)
    return playbook


def update_playbook(
    db: Session, *, playbook: Playbook, actor: Any, description: str | None,
    definition: dict[str, Any] | str | None, trigger: dict[str, Any] | None,
    change_note: str, ip_address: str | None,
) -> Playbook:
    if description is not None:
        playbook.description = description[:2000]
    if trigger is not None:
        playbook.trigger = validate_trigger(trigger)
    if definition is not None:
        clean = parse_definition(definition)
        playbook.current_version += 1
        playbook.definition = clean
        playbook.status = "draft"
        db.add(
            PlaybookVersion(
                playbook_id=playbook.id, version=playbook.current_version, definition=clean,
                change_note=change_note[:500], created_by_id=getattr(actor, "id", None),
            )
        )
    playbook.updated_at = utcnow()
    record_audit(
        db, actor_type="user", actor_id=str(getattr(actor, "id", "system")), action="playbook.updated",
        target_type="playbook", target_id=str(playbook.id), ip_address=ip_address,
        details={"version": playbook.current_version, "change_note": change_note[:200]},
        user_id=getattr(actor, "id", None), tenant_id=playbook.tenant_id,
    )
    db.commit()
    db.refresh(playbook)
    return playbook


def set_status(
    db: Session, *, playbook: Playbook, actor: Any, status: str, ip_address: str | None
) -> Playbook:
    if status not in PLAYBOOK_STATUSES:
        raise BadRequestError("Unsupported playbook status.", details={"allowed": list(PLAYBOOK_STATUSES)})
    playbook.status = status
    playbook.updated_at = utcnow()
    record_audit(
        db, actor_type="user", actor_id=str(getattr(actor, "id", "system")), action="playbook.status_changed",
        target_type="playbook", target_id=str(playbook.id), ip_address=ip_address,
        details={"status": status}, user_id=getattr(actor, "id", None), tenant_id=playbook.tenant_id,
    )
    db.commit()
    db.refresh(playbook)
    return playbook


def playbook_for_tenant(db: Session, playbook_id: uuid.UUID, tenant_id: str) -> Playbook:
    playbook = db.get(Playbook, playbook_id)
    if playbook is None or playbook.tenant_id != tenant_id:
        raise NotFoundError("Playbook was not found.")
    return playbook


def _ctx_alert(db: Session, alert_id: uuid.UUID | None, tenant_id: str) -> Alert | None:
    if alert_id is None:
        return None
    alert = db.get(Alert, alert_id)
    if alert is None or alert.tenant_id != tenant_id:
        raise NotFoundError("Alert was not found.")
    return alert


def _ctx_incident(db: Session, incident_id: uuid.UUID | None, tenant_id: str) -> Incident | None:
    if incident_id is None:
        return None
    incident = db.get(Incident, incident_id)
    if incident is None or incident.tenant_id != tenant_id:
        raise NotFoundError("Incident was not found.")
    return incident


def _build_context(db: Session, alert: Alert | None, incident: Incident | None) -> dict[str, Any]:
    context: dict[str, Any] = {}
    endpoint = None
    if alert is not None:
        context["alert"] = {
            "id": str(alert.id),
            "title": alert.title,
            "severity": alert.severity,
            "category": alert.category,
            "rule_id": alert.rule_id,
            "confidence": alert.confidence,
            "status": alert.status,
            "techniques": list(alert.techniques or []),
            "event_ids": list(alert.event_ids or []),
            "evidence": alert.evidence,
        }
        context["endpoint_id"] = str(alert.endpoint_id)
        endpoint = db.get(Endpoint, alert.endpoint_id)
    elif incident is not None:
        context["incident"] = {
            "id": str(incident.id),
            "title": incident.title,
            "severity": incident.severity,
            "status": incident.status,
            "summary": incident.summary,
        }
    if endpoint is not None:
        context["endpoint"] = {
            "id": str(endpoint.id), "hostname": endpoint.hostname, "os_name": endpoint.os_name,
            "os_version": endpoint.os_version, "status": endpoint.status, "tags": list(endpoint.tags or []),
        }
    return context


def run_playbook(
    db: Session,
    settings: Settings,
    *,
    playbook: Playbook,
    actor: Any,
    mode: str,
    alert_id: uuid.UUID | None,
    incident_id: uuid.UUID | None,
    ip_address: str | None,
    allow_draft: bool = False,
) -> PlaybookRun:
    if mode not in ("dry_run", "live"):
        raise BadRequestError("Playbook mode must be 'dry_run' or 'live'.")
    if playbook.status != "active" and not (allow_draft and playbook.status == "draft"):
        raise ConflictError("Only active playbooks can be run, unless running a draft in dry-run mode.", details={"status": playbook.status})
    if mode == "live" and playbook.status != "active":
        raise ConflictError("A draft playbook can only be run in dry-run mode.")
    alert = _ctx_alert(db, alert_id, playbook.tenant_id)
    incident = _ctx_incident(db, incident_id, playbook.tenant_id)
    if alert is None and incident is None:
        raise BadRequestError("A playbook run requires alert_id or incident_id.")
    now = utcnow()
    context = _build_context(db, alert, incident)
    run = PlaybookRun(
        tenant_id=playbook.tenant_id, playbook_id=playbook.id, playbook_version=playbook.current_version,
        alert_id=alert.id if alert else None, incident_id=incident.id if incident else None,
        mode=mode, status="running", context=context, steps=[], requested_by_id=getattr(actor, "id", None),
        created_at=now,
    )
    db.add(run)
    db.flush()
    chain = process_steps(db, settings, playbook=playbook, run=run, actor=actor, ip_address=ip_address, resume_from=0)
    record_audit(
        db, actor_type="user", actor_id=str(getattr(actor, "id", "system")),
        action=f"playbook.run_{run.status}", target_type="playbook_run", target_id=str(run.id),
        ip_address=ip_address,
        details={"playbook_id": str(playbook.id), "mode": mode, "version": run.playbook_version},
        user_id=getattr(actor, "id", None), tenant_id=playbook.tenant_id,
    )
    db.commit()
    db.refresh(run)
    return run


def _preview_step(step: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in step.items() if k != "parameters"}


def process_steps(
    db: Session,
    settings: Settings,
    *,
    playbook: Playbook,
    run: PlaybookRun,
    actor: Any,
    ip_address: str | None,
    resume_from: int = 0,
) -> list[dict[str, Any]]:
    steps_def = list((playbook.definition or {}).get("steps") or [])
    recorded: list[dict[str, Any]] = list(run.steps or [])
    alert = db.get(Alert, run.alert_id) if run.alert_id else None
    incident = db.get(Incident, run.incident_id) if run.incident_id else None
    tenant_id = run.tenant_id
    for index in range(resume_from, len(steps_def)):
        step = steps_def[index]
        entry: dict[str, Any] = {
            "index": index, "id": step["id"], "type": step["type"], "status": "pending",
            "started_at": utcnow().isoformat(),
        }
        if run.mode == "dry_run":
            entry["status"] = "skipped_dry_run"
            entry["would_run"] = True
            if step.get("requires_approval") or step["type"] in ("approval", "collect"):
                entry["would_require_approval"] = True
            entry["plan"] = _preview_step(step)
            entry["finished_at"] = utcnow().isoformat()
            recorded.append(entry)
            run.steps = recorded
            continue
        try:
            if step["type"] == "enrich":
                context = dict(run.context or {})
                context.setdefault("enrichment", []).append(
                    {
                        "step": step["id"],
                        "fields": step.get("fields") or ["alert", "incident", "endpoint"],
                        "alert": run.context.get("alert"),
                        "incident": run.context.get("incident"),
                        "endpoint": run.context.get("endpoint"),
                    }
                )
                run.context = context
                entry["status"] = "succeeded"
            elif step["type"] == "note":
                if incident is None:
                    entry["status"] = "skipped"
                    entry["reason"] = "no incident in run context"
                else:
                    db.add(
                        InvestigationNote(
                            incident_id=incident.id, author_id=getattr(actor, "id", None),
                            author_email=getattr(actor, "email", "playbook"), content=step["content"],
                        )
                    )
                    entry["status"] = "succeeded"
            elif step["type"] == "notify":
                channel_ids: list[uuid.UUID] = []
                for raw in step.get("channel_ids") or []:
                    try:
                        channel_ids.append(uuid.UUID(raw))
                    except (ValueError, TypeError):
                        continue
                subject = step.get("subject") or (
                    f"[Playbook] {playbook.name}: {alert.title if alert else (incident.title if incident else 'run')}"
                )
                body = step.get("body") or (
                    f"Playbook: {playbook.name}\nAlert: {alert.title if alert else '-'}\n"
                    f"Severity: {alert.severity if alert else (incident.severity if incident else '-')}\n"
                    f"Run: {run.id}\nEndpoint: {run.context.get('endpoint_id', '-')}"
                )
                deliveries = notifications.notify_message(
                    db, settings, tenant_id=tenant_id, channel_ids=channel_ids, subject=subject,
                    body=body, payload={"playbook_id": str(playbook.id), "run_id": str(run.id)},
                    alert_id=alert.id if alert else None, incident_id=incident.id if incident else None,
                )
                entry["status"] = "succeeded" if deliveries else "skipped"
                entry["deliveries"] = len(deliveries)
            elif step["type"] == "approval":
                entry["status"] = "awaiting_approval"
                entry["message"] = step.get("message", "Analyst approval required")
                recorded.append(entry)
                run.steps = recorded
                run.status = "awaiting_approval"
                db.commit()
                return recorded
            elif step["type"] == "collect":
                endpoint_id = run.context.get("endpoint_id")
                if not endpoint_id or alert is None:
                    entry["status"] = "skipped"
                    entry["reason"] = "no endpoint in run context"
                else:
                    collection = request_collection(
                        db, settings, tenant_id=tenant_id, actor=actor,
                        endpoint_id=uuid.UUID(endpoint_id), incident_id=incident.id if incident else None,
                        artifacts=list(step.get("artifacts") or []), reason=step.get("reason") or "Playbook collection",
                        ip_address=ip_address,
                    )
                    entry["status"] = "requested"
                    entry["collection_id"] = str(collection.id)
                    entry["requires_approval"] = True
            elif step["type"] in ("respond", "contain_host"):
                endpoint_id = run.context.get("endpoint_id")
                if not endpoint_id:
                    entry["status"] = "skipped"
                    entry["reason"] = "no endpoint in run context"
                else:
                    action = request_action(
                        db, settings, actor, endpoint_id=uuid.UUID(endpoint_id),
                        action_type=step["action_type"], parameters=dict(step.get("parameters") or {}),
                        incident_id=incident.id if incident else None,
                        justification=step.get("justification") or f"Playbook {playbook.name}",
                        ip_address=ip_address,
                    )
                    entry["status"] = "action_requested"
                    entry["action_id"] = str(action.id)
                    entry["action_status"] = action.status
            else:  # pragma: no cover - parse_definition prevents this
                raise BadRequestError("Unsupported step type.")
        except Exception as exc:  # noqa: BLE001 - a step failure ends the run with a recorded error
            entry["status"] = "failed"
            entry["error"] = f"{type(exc).__name__}: {str(exc)[:300]}"
            entry["finished_at"] = utcnow().isoformat()
            recorded.append(entry)
            run.steps = recorded
            run.status = "failed"
            run.error = entry["error"]
            run.finished_at = utcnow()
            db.commit()
            return recorded
        if not entry.get("finished_at"):
            entry["finished_at"] = utcnow().isoformat()
        recorded.append(entry)
        run.steps = recorded
    run.status = "completed"
    run.finished_at = utcnow()
    db.commit()
    return recorded


def approve_run(
    db: Session, settings: Settings, *, run: PlaybookRun, actor: Any, ip_address: str | None
) -> PlaybookRun:
    if run.status != "awaiting_approval":
        raise ConflictError("Playbook run is not awaiting approval.", details={"status": run.status})
    playbook = db.get(Playbook, run.playbook_id)
    if playbook is None:
        raise NotFoundError("Playbook was not found.")
    steps = list(run.steps or [])
    resume_from = len(steps)
    if steps:
        steps[-1]["status"] = "approved"
        steps[-1]["approved_by_id"] = str(getattr(actor, "id", ""))
        steps[-1]["approved_at"] = utcnow().isoformat()
        run.steps = steps
    run.approved_by_id = getattr(actor, "id", None)
    run.status = "running"
    process_steps(db, settings, playbook=playbook, run=run, actor=actor, ip_address=ip_address, resume_from=resume_from)
    record_audit(
        db, actor_type="user", actor_id=str(getattr(actor, "id", "system")), action="playbook.run_approved",
        target_type="playbook_run", target_id=str(run.id), ip_address=ip_address,
        details={"playbook_id": str(playbook.id)}, user_id=getattr(actor, "id", None), tenant_id=run.tenant_id,
    )
    db.commit()
    db.refresh(run)
    return run


def cancel_run(db: Session, *, run: PlaybookRun, actor: Any, ip_address: str | None) -> PlaybookRun:
    if run.status not in ("awaiting_approval", "running"):
        raise ConflictError("Playbook run cannot be cancelled in its current state.", details={"status": run.status})
    run.status = "cancelled"
    run.finished_at = utcnow()
    record_audit(
        db, actor_type="user", actor_id=str(getattr(actor, "id", "system")), action="playbook.run_cancelled",
        target_type="playbook_run", target_id=str(run.id), ip_address=ip_address,
        user_id=getattr(actor, "id", None), tenant_id=run.tenant_id,
    )
    db.commit()
    db.refresh(run)
    return run


def run_for_tenant(db: Session, run_id: uuid.UUID, tenant_id: str) -> PlaybookRun:
    run = db.get(PlaybookRun, run_id)
    if run is None or run.tenant_id != tenant_id:
        raise NotFoundError("Playbook run was not found.")
    return run


def match_playbooks(db: Session, alert: Alert) -> list[Playbook]:
    """Active playbooks whose trigger matches this alert."""
    rows = db.scalars(
        select(Playbook).where(
            Playbook.tenant_id == alert.tenant_id, Playbook.status == "active"
        )
    ).all()
    matched: list[Playbook] = []
    for playbook in rows:
        trigger = playbook.trigger or {}
        if trigger.get("severities") and alert.severity not in trigger["severities"]:
            continue
        if trigger.get("categories") and alert.category not in trigger["categories"]:
            continue
        if trigger.get("rule_ids") and alert.rule_id not in trigger["rule_ids"]:
            continue
        if trigger.get("min_confidence") is not None and alert.confidence < int(trigger["min_confidence"]):
            continue
        matched.append(playbook)
    return matched
