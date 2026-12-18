"""Detection rule evaluation, alert generation, and deterministic event correlation.

Phase 16 rules engine + Phase 17 alert creation + Phase 21 deterministic correlation.
All evaluation here is deterministic and independent of AI availability.
"""

from __future__ import annotations

import hashlib
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.orm import Session

from tecxe_api.db.base import as_utc, utcnow
from tecxe_api.detection.rules import (
    RULES,
    Rule,
    _sigma_view,
    condition_matches_event,
    indicators_from_payload,
    rule_from_dict,
)
from tecxe_api.models import (
    SEVERITY_RANK,
    Alert,
    Detection,
    DetectionRule,
    Endpoint,
    Event,
    EventRelationship,
    Incident,
    IncidentAlert,
    Suppression,
)

# A loaded rule plus how it runs: "active" creates alerts, "shadow" only records detections.
LoadedRule = tuple[Rule, str]


def load_rules(db: Session) -> list[LoadedRule]:
    """Phase 50: built-in rules, overridden or extended by rows in detection_rules."""
    overrides = {row.id: row for row in db.scalars(select(DetectionRule)).all()}
    loaded: list[LoadedRule] = []
    for rule in RULES:
        row = overrides.pop(rule.id, None)
        status = row.status if row is not None else "active"
        if status in ("active", "shadow"):
            loaded.append((rule, status))
    for row in overrides.values():
        if row.status not in ("active", "shadow") or not row.definition:
            continue
        try:
            loaded.append((rule_from_dict({**row.definition, "id": row.id}), row.status))
        except (KeyError, TypeError, ValueError):
            continue
    return loaded


def _payload(event: Event) -> dict:
    return event.payload if isinstance(event.payload, dict) else {}


def find_suppression(db: Session, rule: Rule, endpoint_id: uuid.UUID, payload: dict) -> Suppression | None:
    """Phase 52: first unexpired suppression whose scope and field match this detection."""
    now = utcnow()
    candidates = db.scalars(
        select(Suppression).where(
            (Suppression.rule_id.is_(None)) | (Suppression.rule_id == rule.id),
            (Suppression.endpoint_id.is_(None)) | (Suppression.endpoint_id == endpoint_id),
        )
    ).all()
    for sup in candidates:
        if sup.expires_at is not None and as_utc(sup.expires_at) <= now:
            continue
        match = sup.match or {}
        if all(str(payload.get(k, "")).lower() == str(v).lower() for k, v in match.items()):
            return sup
    return None


@dataclass
class DetectionOutcome:
    rule_id: str
    fingerprint: str
    alert_created: bool
    alert_id: uuid.UUID | None
    incident_id: uuid.UUID | None
    severity: str


def _bucket_start(occurred_at: datetime, window_seconds: int) -> int:
    return int(as_utc(occurred_at).timestamp()) // window_seconds


def _extract_group(event: Event, payload: dict, group_by: str):
    value = payload.get(group_by)
    if value is None:
        value = event.payload.get(group_by) if isinstance(event.payload, dict) else None
    return str(value).strip().lower() if value not in (None, "") else None


PURE_KINDS = ("indicator", "sigma", "event_type")


def _evaluate_indicator_rules(event: Event, rules: list[Rule]) -> list[tuple[Rule, list[Event]]]:
    outcomes: list[tuple[Rule, list[Event]]] = []
    payload = _payload(event)
    for rule in rules:
        if rule.condition.get("kind") not in PURE_KINDS:
            continue
        if condition_matches_event(rule, event.event_type, payload):
            outcomes.append((rule, [event]))
    return outcomes


def _step_matches(step: dict, event: Event) -> bool:
    expected = str(step.get("event_type") or "*")
    if expected != "*" and event.event_type != expected:
        return False
    where = step.get("where")
    if where:
        from tecxe_api.detection.sigma import SigmaError, _match_map

        try:
            return _match_map(where, _sigma_view(_payload(event)))
        except SigmaError:
            return False
    return True


def _evaluate_sequence_rules(db: Session, event: Event, rules: list[Rule]) -> list[tuple[Rule, list[Event]]]:
    """Phase 48: ordered multi-step rules, per endpoint or across all endpoints by group key."""
    outcomes: list[tuple[Rule, list[Event]]] = []
    for rule in rules:
        cond = rule.condition
        if cond.get("kind") != "sequence" or event.event_type not in rule.event_types:
            continue
        steps = list(cond.get("steps") or [])
        if len(steps) < 2 or not _step_matches(steps[-1], event):
            continue
        group_by = cond.get("group_by")
        group_value = _extract_group(event, _payload(event), str(group_by)) if group_by else None
        if group_by and group_value is None:
            continue
        event_time = as_utc(event.occurred_at)
        since = event_time - timedelta(seconds=int(cond.get("window_seconds", 900)))
        earlier_types = {str(st.get("event_type")) for st in steps[:-1]}
        query = select(Event).where(Event.occurred_at >= since, Event.occurred_at <= event_time, Event.id != event.id)
        if "*" not in earlier_types:
            query = query.where(Event.event_type.in_(earlier_types))
        if cond.get("scope", "endpoint") != "global":
            query = query.where(Event.endpoint_id == event.endpoint_id)
        history = db.scalars(query.order_by(Event.occurred_at.asc()).limit(2000)).all()
        if group_by:
            history = [h for h in history if _extract_group(h, _payload(h), str(group_by)) == group_value]
        matched: list[Event] = []
        idx = 0
        for step in steps[:-1]:
            need = max(1, int(step.get("min_count", 1)))
            hits: list[Event] = []
            while idx < len(history) and len(hits) < need:
                if _step_matches(step, history[idx]):
                    hits.append(history[idx])
                idx += 1
            if len(hits) < need:
                break
            matched.extend(hits)
        else:
            outcomes.append((rule, [event, *matched][:20]))
    return outcomes


def _evaluate_threshold_rules(db: Session, event: Event, rules: list[Rule]) -> list[tuple[Rule, list[Event]]]:
    outcomes: list[tuple[Rule, list[Event]]] = []
    payload = event.payload if isinstance(event.payload, dict) else {}
    for rule in rules:
        condition = rule.condition
        if condition.get("kind") != "threshold":
            continue
        if event.event_type != condition.get("event_type"):
            continue
        group_by = str(condition.get("group_by", "username"))
        group_value = _extract_group(event, payload, group_by)
        if group_value is None:
            continue
        event_time = as_utc(event.occurred_at)
        window = timedelta(seconds=int(condition.get("window_seconds", 300)))
        since = event_time - window
        candidates = db.scalars(
            select(Event)
            .where(
                Event.endpoint_id == event.endpoint_id,
                Event.event_type == event.event_type,
                Event.occurred_at >= since,
                Event.occurred_at <= event_time + timedelta(seconds=1),
            )
            .order_by(Event.occurred_at.desc())
            .limit(500)
        ).all()
        matching = [
            candidate
            for candidate in candidates
            if _extract_group(candidate, candidate.payload if isinstance(candidate.payload, dict) else {}, group_by)
            == group_value
        ]
        if len(matching) >= int(condition.get("count", 1)):
            outcomes.append((rule, matching[:20]))
    return outcomes


def _fingerprint(rule: Rule, endpoint_id: uuid.UUID, events: list[Event], group_value: str | None) -> str:
    condition = rule.condition
    if condition.get("kind") == "sequence":
        # One alert per triggering event; the history it matched is evidence only.
        raw = f"{endpoint_id}:{rule.id}:{events[0].id if events else ''}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()
    if condition.get("kind") == "threshold":
        latest = as_utc(events[0].occurred_at) if events else utcnow()
        bucket = _bucket_start(latest, int(condition.get("window_seconds", 300)))
        raw = f"{endpoint_id}:{rule.id}:{group_value}:{bucket}"
    else:
        ids = sorted(str(e.id) for e in events)
        raw = f"{endpoint_id}:{rule.id}:" + ",".join(ids)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _insert_ignore(db: Session, model, rows: list[dict], index_elements: list[str]) -> int:
    if not rows:
        return 0
    dialect = db.get_bind().dialect.name
    if dialect == "postgresql":
        statement = pg_insert(model).values(rows).on_conflict_do_nothing(index_elements=index_elements)
    elif dialect == "sqlite":
        statement = sqlite_insert(model).values(rows).on_conflict_do_nothing(index_elements=index_elements)
    else:
        return 0
    result = db.execute(statement)
    return int(result.rowcount or 0)


def _link_alert_to_incident(
    db: Session, endpoint: Endpoint, alert: Alert, now: datetime
) -> uuid.UUID:
    """Deterministic incident grouping: alerts on the same endpoint within 60 minutes join one incident."""
    window_start = now - timedelta(minutes=60)
    candidate = db.scalars(
        select(Incident)
        .join(IncidentAlert, IncidentAlert.incident_id == Incident.id)
        .join(Alert, Alert.id == IncidentAlert.alert_id)
        .where(
            Alert.endpoint_id == endpoint.id,
            Incident.status.in_(("open", "investigating")),
            Incident.updated_at >= window_start,
        )
        .order_by(Incident.updated_at.desc())
        .limit(1)
    ).first()

    if candidate is None:
        candidate = Incident(
            title=f"{alert.title} - {endpoint.hostname or endpoint.device_id}",
            summary=alert.description,
            status="open",
            severity=alert.severity,
            created_at=now,
            updated_at=now,
            tenant_id=getattr(endpoint, "tenant_id", None) or "default",
        )
        db.add(candidate)
        db.flush()
        reason = "auto: first alert in incident"
    else:
        if SEVERITY_RANK.get(alert.severity, 0) > SEVERITY_RANK.get(candidate.severity, 0):
            candidate.severity = alert.severity
        candidate.updated_at = now
        reason = "auto: same endpoint within 60 minutes"

    db.add(
        IncidentAlert(
            incident_id=candidate.id, alert_id=alert.id, linked_at=now, reason=reason
        )
    )
    db.flush()
    return candidate.id


def evaluate_events(db: Session, endpoint: Endpoint, events: list[Event]) -> list[DetectionOutcome]:
    """Evaluate rules for newly ingested events and persist detections/alerts/incidents."""
    if not events:
        return []
    now = utcnow()
    outcomes: list[DetectionOutcome] = []
    loaded = load_rules(db)
    modes = {rule.id: mode for rule, mode in loaded}
    rules = [rule for rule, _ in loaded]

    for event in events:
        candidates = (
            _evaluate_indicator_rules(event, rules)
            + _evaluate_threshold_rules(db, event, rules)
            + _evaluate_sequence_rules(db, event, rules)
        )
        for rule, matched_events in candidates:
            payload = event.payload if isinstance(event.payload, dict) else {}
            condition = rule.condition
            group_value = (
                _extract_group(event, payload, str(condition.get("group_by", "username")))
                if condition.get("kind") == "threshold"
                else None
            )
            fingerprint = _fingerprint(rule, endpoint.id, matched_events, group_value)
            detection_id = uuid.uuid4()
            detection_evidence = {
                "rule": rule.to_dict(),
                "events": [
                    {
                        "id": str(e.id),
                        "event_id": e.event_id,
                        "event_type": e.event_type,
                        "occurred_at": as_utc(e.occurred_at).isoformat(),
                        "payload": e.payload,
                    }
                    for e in matched_events[:20]
                ],
                "indicators": sorted(indicators_from_payload(payload)),
                "group_value": group_value,
                "count": len(matched_events),
                "mode": modes.get(rule.id, "active"),
            }
            suppression = find_suppression(db, rule, endpoint.id, payload)
            if suppression is not None:
                detection_evidence["suppressed_by"] = str(suppression.id)
            event_ids = [str(e.id) for e in matched_events[:20]]
            inserted = _insert_ignore(
                db,
                Detection,
                [
                    {
                        "id": detection_id,
                        "endpoint_id": endpoint.id,
                        "rule_id": rule.id,
                        "name": rule.name,
                        "category": rule.category,
                        "description": rule.description,
                        "severity": rule.severity,
                        "confidence": rule.confidence,
                        "recommended_action": rule.recommended_action,
                        "evidence": detection_evidence,
                        "event_ids": event_ids,
                        "techniques": list(rule.techniques),
                        "fingerprint": fingerprint,
                        "occurred_at": event.occurred_at,
                        "created_at": now,
                    }
                ],
                ["endpoint_id", "rule_id", "fingerprint"],
            )
            if inserted and (suppression is not None or modes.get(rule.id) == "shadow"):
                if suppression is not None:
                    suppression.hit_count = (suppression.hit_count or 0) + 1
                outcomes.append(
                    DetectionOutcome(
                        rule_id=rule.id,
                        fingerprint=fingerprint,
                        alert_created=False,
                        alert_id=None,
                        incident_id=None,
                        severity=rule.severity,
                    )
                )
                continue
            if inserted == 0:
                outcomes.append(
                    DetectionOutcome(
                        rule_id=rule.id,
                        fingerprint=fingerprint,
                        alert_created=False,
                        alert_id=None,
                        incident_id=None,
                        severity=rule.severity,
                    )
                )
                continue

            alert = Alert(
                endpoint_id=endpoint.id,
                detection_id=detection_id,
                title=rule.name,
                description=rule.description,
                category=rule.category,
                rule_id=rule.id,
                severity=rule.severity,
                confidence=rule.confidence,
                status="new",
                evidence=detection_evidence,
                event_ids=event_ids,
                techniques=list(rule.techniques),
                recommended_action=rule.recommended_action,
                created_at=now,
                updated_at=now,
                tenant_id=getattr(endpoint, "tenant_id", None) or "default",
            )
            db.add(alert)
            db.flush()
            incident_id = _link_alert_to_incident(db, endpoint, alert, now)
            outcomes.append(
                DetectionOutcome(
                    rule_id=rule.id,
                    fingerprint=fingerprint,
                    alert_created=True,
                    alert_id=alert.id,
                    incident_id=incident_id,
                    severity=rule.severity,
                )
            )
    if outcomes:
        db.commit()
    return outcomes


# --- Phase 21 deterministic event correlation --------------------------------

_WINDOW_SECONDS = 600
_CORRELATION_EVENT_TYPES = (
    "process.started",
    "process.stopped",
    "file.created",
    "file.modified",
    "file.deleted",
    "network.connection_opened",
    "network.port_listening",
    "system.autorun_added",
    "system.service_created",
    "system.scheduled_task_created",
)


def correlate_events(db: Session, endpoint_id: uuid.UUID, new_events: list[Event]) -> int:
    """Build deterministic event relationships using pid and temporal proximity."""
    if not new_events:
        return 0
    earliest = min(as_utc(e.occurred_at) for e in new_events)
    since = earliest - timedelta(seconds=_WINDOW_SECONDS)
    recent = db.scalars(
        select(Event)
        .where(
            Event.endpoint_id == endpoint_id,
            Event.occurred_at >= since,
            Event.event_type.in_(_CORRELATION_EVENT_TYPES),
        )
        .order_by(Event.occurred_at.asc())
        .limit(1500)
    ).all()
    by_id = {e.id: e for e in recent}
    for e in new_events:
        by_id.setdefault(e.id, e)
    ordered = sorted(by_id.values(), key=lambda e: as_utc(e.occurred_at))

    rows: list[dict] = []
    seen: set[tuple[uuid.UUID, uuid.UUID, str]] = set()

    def add(source: Event, target: Event, relationship: str, evidence: dict, confidence: int = 95) -> None:
        if source.id == target.id:
            return
        key = (source.id, target.id, relationship)
        if key in seen:
            return
        seen.add(key)
        rows.append(
            {
                "id": uuid.uuid4(),
                "endpoint_id": endpoint_id,
                "source_event_id": source.id,
                "target_event_id": target.id,
                "relationship": relationship,
                "basis": "deterministic",
                "confidence": confidence,
                "evidence": evidence,
                "created_at": utcnow(),
            }
        )

    new_ids = {e.id for e in new_events}
    processes: list[tuple[Event, dict]] = []
    for event in ordered:
        payload = event.payload if isinstance(event.payload, dict) else {}
        if event.event_type == "process.started":
            processes.append((event, payload))

    for index, (proc_event, proc_payload) in enumerate(processes):
        pid = proc_payload.get("pid")
        ppid = proc_payload.get("ppid")
        proc_time = as_utc(proc_event.occurred_at)
        # Parent/child process relationships.
        for parent_event, parent_payload in processes[:index]:
            if ppid is not None and parent_payload.get("pid") == ppid:
                delta = (proc_time - as_utc(parent_event.occurred_at)).total_seconds()
                if -5 <= delta <= _WINDOW_SECONDS:
                    add(
                        parent_event,
                        proc_event,
                        "spawned_process",
                        {"parent_pid": ppid, "child_pid": pid, "delta_seconds": delta},
                    )
        # Same-pid file/network activity following the process start.
        if pid is None:
            continue
        for other in ordered[index + 1 :]:
            if other.id not in new_ids and proc_event.id not in new_ids:
                continue
            other_payload = other.payload if isinstance(other.payload, dict) else {}
            if other_payload.get("pid") != pid:
                continue
            if other.event_type.startswith("file."):
                rel = "process_file_activity"
            elif other.event_type.startswith("network."):
                rel = "process_network_activity"
            else:
                continue
            delta = (as_utc(other.occurred_at) - proc_time).total_seconds()
            if 0 <= delta <= _WINDOW_SECONDS:
                add(
                    proc_event,
                    other,
                    rel,
                    {
                        "pid": pid,
                        "process_name": proc_payload.get("name"),
                        "delta_seconds": delta,
                        "event_type": other.event_type,
                    },
                )

    if not rows:
        return 0
    inserted = _insert_ignore(db, EventRelationship, rows, ["source_event_id", "target_event_id", "relationship"])
    if inserted:
        db.commit()
    return inserted


def process_ingested_events(
    db: Session, endpoint: Endpoint, events: list[Event]
) -> tuple[list[DetectionOutcome], int]:
    """Single entry point called after event persistence: annotate, correlate, then detect."""
    from tecxe_api.services.annotate import annotate_events

    annotate_events(db, endpoint, events)
    relationships = correlate_events(db, endpoint.id, events)
    outcomes = evaluate_events(db, endpoint, events)
    return outcomes, relationships
