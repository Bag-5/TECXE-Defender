"""Incident timeline, attack reconstruction, and investigation reports (Phases 22-23)."""

from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from tecxe_api.db.base import as_utc, utcnow
from tecxe_api.models import (
    Alert,
    Endpoint,
    Event,
    EventRelationship,
    Incident,
    IncidentAlert,
    InvestigationNote,
    Report,
    ResponseAction,
)


def _incident_alerts(db: Session, incident_id: uuid.UUID) -> list[Alert]:
    links = db.scalars(
        select(IncidentAlert).where(IncidentAlert.incident_id == incident_id)
    ).all()
    if not links:
        return []
    return list(
        db.scalars(
            select(Alert)
            .where(Alert.id.in_([link.alert_id for link in links]))
            .order_by(Alert.created_at.asc())
        ).all()
    )


def _incident_events(db: Session, alerts: list[Alert]) -> list[Event]:
    ids: set[uuid.UUID] = set()
    for alert in alerts:
        for raw in alert.event_ids or []:
            try:
                ids.add(uuid.UUID(str(raw)))
            except (ValueError, TypeError):
                continue
    if not ids:
        return []
    # Include deterministically correlated neighbours (parent process, file/network
    # activity) so timelines and process chains have their full context.
    related = db.scalars(
        select(EventRelationship).where(
            (EventRelationship.source_event_id.in_(ids))
            | (EventRelationship.target_event_id.in_(ids))
        )
    ).all()
    for rel in related:
        ids.add(rel.source_event_id)
        ids.add(rel.target_event_id)
    return list(
        db.scalars(
            select(Event).where(Event.id.in_(ids)).order_by(Event.occurred_at.asc()).limit(500)
        ).all()
    )


def _process_chains(events: list[Event]) -> list[dict[str, Any]]:
    processes: list[dict[str, Any]] = []
    for event in events:
        if event.event_type != "process.started":
            continue
        payload = event.payload if isinstance(event.payload, dict) else {}
        processes.append(
            {
                "event_id": event.event_id,
                "db_id": str(event.id),
                "pid": payload.get("pid"),
                "ppid": payload.get("ppid"),
                "name": payload.get("name"),
                "exe": payload.get("exe"),
                "cmdline": payload.get("cmdline"),
                "username": payload.get("username"),
                "occurred_at": as_utc(event.occurred_at).isoformat(),
                "indicators": payload.get("indicators", []),
                "suspicious": bool(payload.get("suspicious")),
            }
        )
    by_pid: dict[Any, dict[str, Any]] = {}
    for proc in processes:
        if proc["pid"] is not None:
            by_pid.setdefault(proc["pid"], proc)
    chains: list[dict[str, Any]] = []
    for proc in processes:
        parent = by_pid.get(proc["ppid"]) if proc["ppid"] is not None else None
        chains.append(
            {
                "process": proc,
                "parent": {
                    "pid": parent["pid"],
                    "name": parent["name"],
                    "event_id": parent["event_id"],
                }
                if parent and parent is not proc
                else None,
                "basis": "deterministic: ppid match within incident evidence",
                "depth": 1 if parent else 0,
            }
        )
    return chains


def _techniques(alerts: list[Alert], events: list[Event]) -> list[dict[str, Any]]:
    found: dict[str, dict[str, Any]] = {}
    for alert in alerts:
        for code in alert.techniques or []:
            entry = found.setdefault(
                str(code),
                {
                    "technique": str(code),
                    "basis": "deterministic_rule",
                    "evidence_class": "confirmed_observation",
                    "sources": [],
                },
            )
            if alert.rule_id not in entry["sources"]:
                entry["sources"].append(alert.rule_id)
    heuristic_map = {
        "office_spawns_shell": "T1204.002",
        "script_engine_encoded_command": "T1059.001",
        "lolbin_download": "T1105",
        "uac_bypass_keywords": "T1548.002",
        "suspicious_autorun_path": "T1547.001",
        "hidden_window_script": "T1564.003",
    }
    for event in events:
        payload = event.payload if isinstance(event.payload, dict) else {}
        indicators = payload.get("indicators")
        if isinstance(indicators, list):
            for indicator in indicators:
                code = heuristic_map.get(str(indicator))
                if code and code not in found:
                    found[code] = {
                        "technique": code,
                        "basis": "heuristic_from_agent_indicator",
                        "evidence_class": "inferred_relationship",
                        "sources": [event.event_id],
                    }
    return list(found.values())


def build_timeline(db: Session, incident: Incident) -> dict[str, Any]:
    alerts = _incident_alerts(db, incident.id)
    events = _incident_events(db, alerts)
    notes = db.scalars(
        select(InvestigationNote)
        .where(InvestigationNote.incident_id == incident.id)
        .order_by(InvestigationNote.created_at.asc())
    ).all()
    actions = db.scalars(
        select(ResponseAction)
        .where(ResponseAction.incident_id == incident.id)
        .order_by(ResponseAction.created_at.asc())
    ).all()
    endpoints = {e.id: e for e in db.scalars(select(Endpoint)).all()}

    event_db_ids = {e.id for e in events}
    relationships = (
        db.scalars(
            select(EventRelationship)
            .where(
                (EventRelationship.source_event_id.in_(event_db_ids))
                | (EventRelationship.target_event_id.in_(event_db_ids))
            )
            .order_by(EventRelationship.created_at.asc())
            .limit(300)
        ).all()
        if event_db_ids
        else []
    )

    items: list[dict[str, Any]] = []
    items.append(
        {
            "timestamp": as_utc(incident.created_at),
            "kind": "incident_created",
            "summary": f"Incident opened: {incident.title}",
            "evidence_class": "confirmed_observation",
            "ref_id": str(incident.id),
            "endpoint_id": None,
            "severity": incident.severity,
            "details": {"status": incident.status},
        }
    )
    for event in events:
        payload = event.payload if isinstance(event.payload, dict) else {}
        summary_bits = [event.event_type]
        for key in ("name", "exe", "path", "remote_ip", "username", "task_name"):
            if payload.get(key):
                summary_bits.append(f"{key}={payload[key]}")
        items.append(
            {
                "timestamp": as_utc(event.occurred_at),
                "kind": "event",
                "summary": " ".join(summary_bits)[:500],
                "evidence_class": "confirmed_observation",
                "ref_id": event.event_id,
                "endpoint_id": event.endpoint_id,
                "severity": None,
                "details": {
                    "event_type": event.event_type,
                    "category": event.category,
                    "payload": payload,
                    "db_id": str(event.id),
                },
            }
        )
    for alert in alerts:
        items.append(
            {
                "timestamp": as_utc(alert.created_at),
                "kind": "alert",
                "summary": f"[{alert.severity.upper()}] {alert.title} (rule {alert.rule_id}, confidence {alert.confidence}%)",
                "evidence_class": "confirmed_observation",
                "ref_id": str(alert.id),
                "endpoint_id": alert.endpoint_id,
                "severity": alert.severity,
                "details": {
                    "status": alert.status,
                    "description": alert.description,
                    "recommended_action": alert.recommended_action,
                    "techniques": alert.techniques,
                },
            }
        )
    for note in notes:
        items.append(
            {
                "timestamp": as_utc(note.created_at),
                "kind": "note",
                "summary": f"Analyst note ({note.author_email}): {note.content[:300]}",
                "evidence_class": "analyst_input",
                "ref_id": str(note.id),
                "endpoint_id": None,
                "severity": None,
                "details": {"author": note.author_email, "content": note.content},
            }
        )
    for action in actions:
        items.append(
            {
                "timestamp": as_utc(action.created_at),
                "kind": "response_action",
                "summary": f"Response action {action.action_type} [{action.status}]",
                "evidence_class": "confirmed_observation",
                "ref_id": str(action.id),
                "endpoint_id": action.endpoint_id,
                "severity": None,
                "details": {
                    "response_level": action.response_level,
                    "status": action.status,
                    "parameters": action.parameters,
                },
            }
        )
    items.sort(key=lambda item: item["timestamp"])

    rel_out = []
    for rel in relationships:
        source = db.get(Event, rel.source_event_id)
        target = db.get(Event, rel.target_event_id)
        rel_out.append(
            {
                "id": str(rel.id),
                "relationship": rel.relationship,
                "basis": rel.basis,
                "confidence": rel.confidence,
                "evidence_class": "inferred_relationship",
                "source_event_id": source.event_id if source else str(rel.source_event_id),
                "target_event_id": target.event_id if target else str(rel.target_event_id),
                "source_event_type": source.event_type if source else None,
                "target_event_type": target.event_type if target else None,
                "details": rel.evidence,
            }
        )

    chains = _process_chains(events)
    techniques = _techniques(alerts, events)
    affected = sorted({str(e.endpoint_id) for e in events} | {str(a.endpoint_id) for a in alerts})
    summary = (
        f"Incident '{incident.title}' affects {len(affected)} endpoint(s), contains "
        f"{len(alerts)} alert(s) and {len(events)} evidence event(s). "
        f"Status: {incident.status}; highest severity: {incident.severity}."
    )
    return {
        "incident_id": incident.id,
        "generated_at": utcnow(),
        "items": items,
        "process_chains": chains,
        "relationships": rel_out,
        "potential_techniques": techniques,
        "summary": summary,
    }


def _md_escape(text: Any) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ")


def render_report_markdown(content: dict[str, Any]) -> str:
    lines: list[str] = []
    lines.append(f"# Investigation Report — {content['title']}")
    lines.append("")
    lines.append(f"- **Report ID:** `{content['report_id']}`")
    lines.append(f"- **Incident ID:** `{content['incident']['id']}`")
    lines.append(f"- **Generated:** {content['generated_at']}")
    lines.append(f"- **Status / Severity:** {content['incident']['status']} / {content['incident']['severity']}")
    lines.append("")
    lines.append("## Executive Summary")
    lines.append("")
    lines.append(content["summary"])
    lines.append("")
    lines.append("## Incident Overview")
    lines.append("")
    lines.append(f"{content['incident']['title']}")
    lines.append("")
    if content["incident"].get("summary"):
        lines.append(content["incident"]["summary"])
        lines.append("")
    lines.append("### Affected Endpoints")
    lines.append("")
    if content["affected_endpoints"]:
        lines.append("| Hostname | Device ID | OS | Endpoint ID |")
        lines.append("|---|---|---|---|")
        for endpoint in content["affected_endpoints"]:
            lines.append(
                "| "
                + " | ".join(
                    _md_escape(endpoint.get(key) or "")
                    for key in ("hostname", "device_id", "os_name", "id")
                )
                + " |"
            )
    else:
        lines.append("_No affected endpoints recorded._")
    lines.append("")
    lines.append("## Detections and Explanations")
    lines.append("")
    if content["detections"]:
        for det in content["detections"]:
            lines.append(f"### {det['title']} ({det['severity']}, confidence {det['confidence']}%)")
            lines.append("")
            lines.append(f"- **Rule:** `{det['rule_id']}`")
            lines.append(f"- **Category:** {det['category']}")
            lines.append(f"- **Description:** {det['description']}")
            lines.append(f"- **Recommended action:** {det['recommended_action']}")
            if det.get("techniques"):
                lines.append(f"- **Techniques:** {', '.join(str(t) for t in det['techniques'])}")
            lines.append(f"- **Evidence event references:** {', '.join(det.get('event_refs', [])) or 'n/a'}")
            lines.append("")
    else:
        lines.append("_No detections linked._")
        lines.append("")
    lines.append("## Timeline")
    lines.append("")
    if content["timeline"]:
        lines.append("| Time (UTC) | Type | Evidence class | Summary | Reference |")
        lines.append("|---|---|---|---|---|")
        for item in content["timeline"]:
            lines.append(
                "| "
                + " | ".join(
                    [
                        _md_escape(item["timestamp"]),
                        _md_escape(item["kind"]),
                        _md_escape(item["evidence_class"]),
                        _md_escape(item["summary"])[:400],
                        _md_escape(item["ref_id"]),
                    ]
                )
                + " |"
            )
    else:
        lines.append("_Timeline is empty._")
    lines.append("")
    lines.append("## Potential Attack Techniques")
    lines.append("")
    if content["potential_techniques"]:
        for tech in content["potential_techniques"]:
            lines.append(
                f"- `{tech['technique']}` — basis: {tech['basis']}, class: {tech['evidence_class']}, sources: {', '.join(tech.get('sources', []))}"
            )
    else:
        lines.append("_No techniques identified._")
    lines.append("")
    lines.append("## Investigation Findings (Analyst Notes)")
    lines.append("")
    if content["investigation_notes"]:
        for note in content["investigation_notes"]:
            lines.append(f"- **{note['author']}** ({note['created_at']}): {note['content']}")
    else:
        lines.append("_No analyst notes recorded._")
    lines.append("")
    lines.append("## AI-Assisted Findings (Advisory Hypothesis)")
    lines.append("")
    ai = content.get("ai_findings")
    if ai and ai.get("result"):
        result = ai["result"]
        lines.append(f"_Model: {ai.get('model')}; advisory only — hypotheses require analyst verification._")
        lines.append("")
        lines.append(f"**Summary:** {result.get('summary', '')}")
        lines.append("")
        for key, label in (
            ("what_happened", "What happened"),
            ("why_detected", "Why detected"),
            ("possible_risks", "Possible risks"),
            ("investigation_steps", "Suggested investigation steps"),
            ("assumptions", "Assumptions (unverified)"),
            ("recommended_containment", "Recommended containment"),
            ("evidence_referenced", "Evidence referenced"),
        ):
            value = result.get(key)
            if not value:
                continue
            lines.append(f"### {label}")
            if isinstance(value, list):
                lines.extend(f"- {item}" for item in value)
            else:
                lines.append(str(value))
            lines.append("")
    else:
        lines.append("_No AI analysis available or included. Deterministic evidence stands on its own._")
        lines.append("")
    lines.append("## Recommended Actions")
    lines.append("")
    for rec in content["recommendations"]:
        lines.append(f"- {rec}")
    lines.append("")
    lines.append("## Response Actions")
    lines.append("")
    if content["response_actions"]:
        lines.append("| Action | Level | Status | Endpoint | Created (UTC) |")
        lines.append("|---|---|---|---|---|")
        for action in content["response_actions"]:
            lines.append(
                "| "
                + " | ".join(
                    [
                        _md_escape(action["action_type"]),
                        _md_escape(action["response_level"]),
                        _md_escape(action["status"]),
                        _md_escape(action["endpoint_id"]),
                        _md_escape(action["created_at"]),
                    ]
                )
                + " |"
            )
    else:
        lines.append("_No response actions requested._")
    lines.append("")
    lines.append("---")
    lines.append("")
    lines.append(
        "Evidence classes used: `confirmed_observation` (raw telemetry or deterministic rule), "
        "`inferred_relationship` (deterministic correlation or heuristic), `analyst_input`, "
        "`ai_hypothesis` (unverified AI output)."
    )
    return "\n".join(lines)


def generate_report(
    db: Session,
    incident: Incident,
    *,
    generated_by_id: uuid.UUID | None,
    title: str | None = None,
    include_ai: bool = True,
) -> Report:
    alerts = _incident_alerts(db, incident.id)
    events = _incident_events(db, alerts)
    timeline = build_timeline(db, incident)
    notes = db.scalars(
        select(InvestigationNote)
        .where(InvestigationNote.incident_id == incident.id)
        .order_by(InvestigationNote.created_at.asc())
    ).all()
    actions = db.scalars(
        select(ResponseAction)
        .where(ResponseAction.incident_id == incident.id)
        .order_by(ResponseAction.created_at.asc())
    ).all()
    endpoint_ids = {a.endpoint_id for a in alerts} | {e.endpoint_id for e in events}
    endpoints = (
        db.scalars(select(Endpoint).where(Endpoint.id.in_(endpoint_ids))).all() if endpoint_ids else []
    )
    report_id = uuid.uuid4()
    latest = db.scalars(
        select(Report).where(Report.incident_id == incident.id).order_by(Report.version.desc()).limit(1)
    ).first()
    version = (latest.version + 1) if latest else 1

    detections: list[dict[str, Any]] = []
    for alert in alerts:
        detections.append(
            {
                "alert_id": str(alert.id),
                "title": alert.title,
                "rule_id": alert.rule_id,
                "category": alert.category,
                "severity": alert.severity,
                "confidence": alert.confidence,
                "description": alert.description,
                "recommended_action": alert.recommended_action,
                "techniques": alert.techniques,
                "event_refs": alert.event_ids or [],
                "status": alert.status,
            }
        )
    ai_findings = None
    if include_ai and incident.ai_summary:
        ai_findings = {"model": f"see analysis record", "result": incident.ai_summary}

    recommendations: list[str] = []
    for alert in alerts:
        if alert.recommended_action and alert.recommended_action not in recommendations:
            recommendations.append(alert.recommended_action)
    if include_ai and incident.ai_summary:
        for item in incident.ai_summary.get("recommended_containment", []) or []:
            if item not in recommendations:
                recommendations.append(item)
    recommendations.append(
        "Response actions beyond level 1 require administrator approval and remain bounded by policy."
    )

    content = {
        "report_id": str(report_id),
        "title": title or f"Incident Investigation Report — {incident.title}",
        "version": version,
        "generated_at": utcnow().isoformat(),
        "incident": {
            "id": str(incident.id),
            "title": incident.title,
            "summary": incident.summary,
            "status": incident.status,
            "severity": incident.severity,
            "created_at": as_utc(incident.created_at).isoformat(),
            "updated_at": as_utc(incident.updated_at).isoformat(),
        },
        "summary": timeline["summary"] + " " + (
            "AI findings are hypotheses only; confirmed observations are backed by deterministic "
            "detections and raw events."
        ),
        "affected_endpoints": [
            {
                "id": str(e.id),
                "hostname": e.hostname,
                "device_id": e.device_id,
                "os_name": e.os_name,
            }
            for e in endpoints
        ],
        "detections": detections,
        "timeline": [
            {
                "timestamp": item["timestamp"].isoformat()
                if hasattr(item["timestamp"], "isoformat")
                else str(item["timestamp"]),
                "kind": item["kind"],
                "evidence_class": item["evidence_class"],
                "summary": item["summary"],
                "ref_id": item["ref_id"],
            }
            for item in timeline["items"]
        ],
        "potential_techniques": timeline["potential_techniques"],
        "process_chains": timeline["process_chains"],
        "relationships": timeline["relationships"],
        "investigation_notes": [
            {
                "author": n.author_email,
                "content": n.content,
                "created_at": as_utc(n.created_at).isoformat(),
            }
            for n in notes
        ],
        "ai_findings": ai_findings,
        "recommendations": recommendations,
        "response_actions": [
            {
                "id": str(a.id),
                "action_type": a.action_type,
                "response_level": a.response_level,
                "status": a.status,
                "endpoint_id": str(a.endpoint_id),
                "created_at": as_utc(a.created_at).isoformat(),
            }
            for a in actions
        ],
    }
    markdown = render_report_markdown(content)
    report = Report(
        id=report_id,
        incident_id=incident.id,
        title=content["title"],
        version=version,
        generated_by_id=generated_by_id,
        content=content,
        markdown=markdown,
        created_at=utcnow(),
    )
    db.add(report)
    db.commit()
    db.refresh(report)
    return report
