"""Phases 60-61: process trees, cross-host attack timelines, and entity graph.

Everything here is built deterministically from stored events, alerts,
incidents, notes and response actions. AI is never required.
"""

from __future__ import annotations

import uuid
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from tecxe_api.core.errors import BadRequestError, NotFoundError
from tecxe_api.db.base import as_utc
from tecxe_api.models import (
    Alert,
    Endpoint,
    Event,
    Incident,
    IncidentAlert,
    InvestigationNote,
    ResponseAction,
    TicketLink,
)

MAX_TREE_EVENTS = 800
MAX_TREE_DEPTH = 32
MAX_GRAPH_EVENTS = 2000
MAX_GRAPH_NODES = 300
MAX_TIMELINE_ITEMS = 1000


def _as_uuid_list(values: list[Any]) -> list[uuid.UUID]:
    out: list[uuid.UUID] = []
    for raw in values or []:
        try:
            out.append(uuid.UUID(str(raw)))
        except (ValueError, TypeError):
            continue
    return out


def _incident_alert_ids(db: Session, incident_id: uuid.UUID) -> list[uuid.UUID]:
    return list(
        db.scalars(select(IncidentAlert.alert_id).where(IncidentAlert.incident_id == incident_id)).all()
    )


def _events_by_ids(db: Session, ids: list[uuid.UUID], tenant_id: str) -> list[Event]:
    if not ids:
        return []
    return list(
        db.scalars(
            select(Event)
            .where(Event.id.in_(ids), Event.tenant_id == tenant_id)
            .order_by(Event.occurred_at.asc())
        ).all()
    )


def _window_events(
    db: Session,
    endpoint_ids: set[uuid.UUID],
    start: datetime | None,
    end: datetime | None,
    tenant_id: str,
    limit: int = MAX_TREE_EVENTS,
) -> list[Event]:
    if not endpoint_ids:
        return []
    statement = select(Event).where(
        Event.tenant_id == tenant_id, Event.endpoint_id.in_(list(endpoint_ids))
    )
    if start is not None:
        statement = statement.where(Event.occurred_at >= start)
    if end is not None:
        statement = statement.where(Event.occurred_at <= end)
    return list(db.scalars(statement.order_by(Event.occurred_at.asc()).limit(limit)).all())


def _process_node(event: Event) -> dict[str, Any] | None:
    payload = event.payload or {}
    pid = payload.get("pid")
    if pid is None:
        return None
    try:
        pid_int = int(pid)
    except (TypeError, ValueError):
        return None
    ppid_raw = payload.get("ppid")
    try:
        ppid_int = int(ppid_raw) if ppid_raw is not None else None
    except (TypeError, ValueError):
        ppid_int = None
    return {
        "node_id": f"{pid_int}:{payload.get('create_time') or event.event_id[:8]}",
        "pid": pid_int,
        "ppid": ppid_int,
        "name": str(payload.get("name") or payload.get("process_name") or payload.get("image") or "unknown"),
        "cmdline": str(payload.get("cmdline") or payload.get("command_line") or payload.get("command") or ""),
        "user": str(payload.get("user") or payload.get("username") or ""),
        "create_time": payload.get("create_time"),
        "occurred_at": as_utc(event.occurred_at).isoformat(),
        "event_id": event.event_id,
        "event_type": event.event_type,
        "indicators": list(payload.get("indicators") or [])[:20],
        "hash": payload.get("sha256") or payload.get("hash"),
        "children": [],
    }


def _build_tree(events: list[Event]) -> dict[str, Any]:
    nodes: list[dict[str, Any]] = []
    by_key: dict[str, dict[str, Any]] = {}
    for event in events:
        node = _process_node(event)
        if node is None:
            continue
        key = f"{node['pid']}:{node['ppid']}"
        existing = by_key.get(key)
        if existing is not None:
            # Merge richer details from later events for the same process pair.
            for field in ("cmdline", "user", "hash", "create_time"):
                if not existing.get(field) and node.get(field):
                    existing[field] = node[field]
            if node["indicators"]:
                merged = sorted(set(existing["indicators"]) | set(node["indicators"]))
                existing["indicators"] = merged[:20]
            continue
        node["_key"] = key
        by_key[key] = node
        nodes.append(node)

    # Map pid -> primary node (prefer one without parent pid reference conflict).
    by_pid: dict[int, dict[str, Any]] = {}
    for node in nodes:
        by_pid.setdefault(node["pid"], node)
    roots: list[dict[str, Any]] = []
    for node in nodes:
        ppid = node.get("ppid")
        parent = by_pid.get(ppid) if ppid is not None and ppid != node["pid"] else None
        if parent is not None and parent is not node:
            parent["children"].append(node)
        else:
            roots.append(node)

    # Break cycles / cut depths beyond MAX_TREE_DEPTH.
    def prune(node: dict[str, Any], depth: int, seen: set[int]) -> None:
        node.pop("_key", None)
        if depth >= MAX_TREE_DEPTH or node["pid"] in seen:
            node["children"] = []
            return
        seen = seen | {node["pid"]}
        for child in node["children"]:
            prune(child, depth + 1, seen)

    for root in roots:
        prune(root, 0, set())
    return {"roots": roots, "node_count": len(nodes)}


def alert_process_tree(db: Session, alert: Alert, tenant_id: str) -> dict[str, Any]:
    endpoint = db.get(Endpoint, alert.endpoint_id)
    event_ids = _as_uuid_list(alert.event_ids or [])
    referenced = _events_by_ids(db, event_ids, tenant_id)
    times = [as_utc(e.occurred_at) for e in referenced] or [as_utc(alert.created_at)]
    start = min(times) - timedelta(minutes=15)
    end = max(times) + timedelta(minutes=15)
    expanded = _window_events(db, {alert.endpoint_id}, start, end, tenant_id)
    merged: dict[uuid.UUID, Event] = {e.id: e for e in expanded}
    for event in referenced:
        merged[event.id] = event
    ordered = sorted(merged.values(), key=lambda e: as_utc(e.occurred_at))[:MAX_TREE_EVENTS]
    tree = _build_tree(ordered)
    return {
        "alert_id": str(alert.id),
        "endpoint_id": str(alert.endpoint_id),
        "hostname": endpoint.hostname if endpoint else "",
        "window_start": start.isoformat(),
        "window_end": end.isoformat(),
        "event_count": len(ordered),
        "roots": tree["roots"],
        "node_count": tree["node_count"],
        "truncated": len(merged) > MAX_TREE_EVENTS,
    }


def incident_process_trees(db: Session, incident: Incident, tenant_id: str) -> dict[str, Any]:
    alert_ids = _incident_alert_ids(db, incident.id)
    alerts = (
        db.scalars(select(Alert).where(Alert.id.in_(alert_ids), Alert.tenant_id == tenant_id)).all()
        if alert_ids
        else []
    )
    trees: list[dict[str, Any]] = []
    for alert in alerts:
        trees.append(alert_process_tree(db, alert, tenant_id))
    # Merge per-endpoint roots for endpoints that have multiple alerts.
    by_endpoint: dict[str, dict[str, Any]] = {}
    for tree in trees:
        group = by_endpoint.setdefault(
            tree["endpoint_id"],
            {
                "endpoint_id": tree["endpoint_id"],
                "hostname": tree["hostname"],
                "roots": [],
                "node_count": 0,
            },
        )
        existing_event_ids = {
            root.get("event_id") for root in group["roots"]
        }
        for root in tree["roots"]:
            if root.get("event_id") not in existing_event_ids:
                group["roots"].append(root)
        group["node_count"] += tree["node_count"]
    return {
        "incident_id": str(incident.id),
        "hosts": list(by_endpoint.values()),
        "alert_count": len(alerts),
    }


def attack_timeline(
    db: Session,
    *,
    tenant_id: str,
    alert_id: uuid.UUID | None = None,
    incident_id: uuid.UUID | None = None,
    limit: int = 500,
) -> dict[str, Any]:
    limit = max(1, min(MAX_TIMELINE_ITEMS, limit))
    items: list[dict[str, Any]] = []
    endpoints: dict[str, str] = {}
    alert_ids: list[uuid.UUID] = []

    if alert_id is not None:
        alert = db.get(Alert, alert_id)
        if alert is None or alert.tenant_id != tenant_id:
            raise NotFoundError("Alert was not found.")
        alerts = [alert]
    elif incident_id is not None:
        incident = db.get(Incident, incident_id)
        if incident is None or incident.tenant_id != tenant_id:
            raise NotFoundError("Incident was not found.")
        ids = _incident_alert_ids(db, incident_id)
        alerts = list(
            db.scalars(
                select(Alert).where(Alert.id.in_(ids), Alert.tenant_id == tenant_id)
            ).all()
        ) if ids else []
        alerts.sort(key=lambda a: as_utc(a.created_at))
    else:
        raise BadRequestError("Provide alert_id or incident_id.")

    alert_ids = [a.id for a in alerts]
    event_ids: list[uuid.UUID] = []
    for alert in alerts:
        endpoint = db.get(Endpoint, alert.endpoint_id)
        endpoints[str(alert.endpoint_id)] = endpoint.hostname if endpoint else ""
        event_ids.extend(_as_uuid_list(alert.event_ids or []))
        items.append(
            {
                "kind": "alert",
                "at": as_utc(alert.created_at).isoformat(),
                "endpoint_id": str(alert.endpoint_id),
                "hostname": endpoints[str(alert.endpoint_id)],
                "title": alert.title,
                "severity": alert.severity,
                "rule_id": alert.rule_id,
                "alert_id": str(alert.id),
                "summary": alert.description[:400],
            }
        )
    events = _events_by_ids(db, list(dict.fromkeys(event_ids)), tenant_id)
    # Expand around the referenced events per endpoint when the sample is small.
    if alerts:
        referenced_times = [as_utc(e.occurred_at) for e in events] or [as_utc(a.created_at) for a in alerts]
        start = min(referenced_times) - timedelta(minutes=15)
        end = max(referenced_times) + timedelta(minutes=15)
        expanded = _window_events(db, {a.endpoint_id for a in alerts}, start, end, tenant_id, limit=MAX_TREE_EVENTS)
        merged = {e.id: e for e in events}
        for event in expanded:
            merged.setdefault(event.id, event)
        events = sorted(merged.values(), key=lambda e: as_utc(e.occurred_at))[:MAX_TREE_EVENTS]
        for event in expanded:
            if str(event.endpoint_id) not in endpoints:
                endpoint = db.get(Endpoint, event.endpoint_id)
                endpoints[str(event.endpoint_id)] = endpoint.hostname if endpoint else ""
    for event in events:
        payload = event.payload or {}
        items.append(
            {
                "kind": "event",
                "at": as_utc(event.occurred_at).isoformat(),
                "endpoint_id": str(event.endpoint_id),
                "hostname": endpoints.get(str(event.endpoint_id), ""),
                "category": event.category,
                "event_type": event.event_type,
                "event_id": event.event_id,
                "title": _event_title(event),
                "summary": _event_summary(payload),
                "indicators": list(payload.get("indicators") or [])[:10],
            }
        )
    if incident_id is not None:
        notes = db.scalars(
            select(InvestigationNote)
            .where(InvestigationNote.incident_id == incident_id)
            .order_by(InvestigationNote.created_at.asc())
        ).all()
        for note in notes:
            items.append(
                {
                    "kind": "note",
                    "at": as_utc(note.created_at).isoformat(),
                    "title": f"Analyst note ({note.author_email})",
                    "summary": note.content[:600],
                }
            )
        if alert_ids:
            actions = db.scalars(
                select(ResponseAction).where(
                    ResponseAction.incident_id == incident_id,
                    ResponseAction.tenant_id == tenant_id,
                )
            ).all()
            for action in actions:
                items.append(
                    {
                        "kind": "response",
                        "at": as_utc(action.created_at).isoformat(),
                        "endpoint_id": str(action.endpoint_id),
                        "title": f"Response: {action.action_type}",
                        "summary": f"status={action.status} level={action.response_level}",
                    }
                )
            tickets = db.scalars(
                select(TicketLink).where(
                    TicketLink.incident_id == incident_id, TicketLink.tenant_id == tenant_id
                )
            ).all()
            for ticket in tickets:
                items.append(
                    {
                        "kind": "ticket",
                        "at": as_utc(ticket.created_at).isoformat(),
                        "title": f"Ticket {ticket.provider}: {ticket.external_key or ticket.external_id}",
                        "summary": ticket.external_status,
                    }
                )
    items.sort(key=lambda item: item["at"])
    return {
        "alert_id": str(alert_id) if alert_id else None,
        "incident_id": str(incident_id) if incident_id else None,
        "hosts": [{"endpoint_id": eid, "hostname": host} for eid, host in endpoints.items()],
        "items": items[:limit],
        "total": len(items),
    }


def _event_title(event: Event) -> str:
    payload = event.payload or {}
    if event.category == "process":
        name = payload.get("name") or payload.get("process_name") or payload.get("image") or "process"
        return f"{event.event_type}: {name}"
    if event.category == "network":
        dest = payload.get("remote_ip") or payload.get("dest_ip") or payload.get("ip") or payload.get("domain") or "?"
        return f"{event.event_type}: {dest}"
    if event.category == "file":
        return f"{event.event_type}: {payload.get('path') or payload.get('file_path') or '?'}"
    return event.event_type


def _event_summary(payload: dict[str, Any]) -> str:
    keys = ("pid", "ppid", "cmdline", "command_line", "remote_ip", "remote_port", "domain", "path", "user", "username", "sha256")
    parts = [f"{k}={str(payload[k])[:160]}" for k in keys if payload.get(k) is not None]
    return "; ".join(parts)[:600]


# ---------------------------------------------------------------- Entity graph


class _GraphBuilder:
    def __init__(self) -> None:
        self.nodes: dict[str, dict[str, Any]] = {}
        self.edges: dict[tuple[str, str, str], dict[str, Any]] = {}

    def node(self, node_type: str, value: str, **extra: Any) -> str:
        nid = f"{node_type}:{value}"
        if nid not in self.nodes:
            if len(self.nodes) >= MAX_GRAPH_NODES:
                return nid
            self.nodes[nid] = {"id": nid, "type": node_type, "value": value, "count": 0}
            self.nodes[nid].update({k: v for k, v in extra.items() if v not in (None, "")})
        self.nodes[nid]["count"] += 1
        return nid

    def edge(self, source: str | None, target: str | None, relation: str) -> None:
        if not source or not target or source == target:
            return
        if source not in self.nodes or target not in self.nodes:
            return
        key = (source, target, relation)
        if key not in self.edges:
            self.edges[key] = {"source": source, "target": target, "relation": relation, "count": 0}
        self.edges[key]["count"] += 1


def _event_entities(event: Event) -> dict[str, Any]:
    p = event.payload or {}
    return {
        "pid": p.get("pid"),
        "ppid": p.get("ppid"),
        "process": p.get("name") or p.get("process_name") or p.get("image"),
        "user": p.get("user") or p.get("username"),
        "ip": p.get("remote_ip") or p.get("dest_ip") or p.get("ip") or p.get("local_ip"),
        "domain": p.get("domain") or p.get("query_name") or p.get("dns_query"),
        "file": p.get("path") or p.get("file_path") or p.get("target_path"),
        "hash": p.get("sha256") or p.get("hash"),
        "cmdline": p.get("cmdline") or p.get("command_line") or p.get("command"),
    }


def build_entity_graph(
    db: Session,
    *,
    tenant_id: str,
    alert_id: uuid.UUID | None = None,
    incident_id: uuid.UUID | None = None,
    endpoint_id: uuid.UUID | None = None,
    since: datetime | None = None,
    until: datetime | None = None,
    limit: int = 500,
) -> dict[str, Any]:
    events: list[Event] = []
    endpoints: dict[str, Endpoint] = {}
    alerts: list[Alert] = []

    if alert_id is not None:
        alert = db.get(Alert, alert_id)
        if alert is None or alert.tenant_id != tenant_id:
            raise NotFoundError("Alert was not found.")
        alerts = [alert]
    elif incident_id is not None:
        incident = db.get(Incident, incident_id)
        if incident is None or incident.tenant_id != tenant_id:
            raise NotFoundError("Incident was not found.")
        ids = _incident_alert_ids(db, incident_id)
        alerts = list(
            db.scalars(select(Alert).where(Alert.id.in_(ids), Alert.tenant_id == tenant_id)).all()
        ) if ids else []

    if alerts:
        endpoint_ids = {a.endpoint_id for a in alerts}
        event_ids = [eid for a in alerts for eid in _as_uuid_list(a.event_ids or [])]
        events = _events_by_ids(db, event_ids, tenant_id)
        times = [as_utc(e.occurred_at) for e in events] or [as_utc(a.created_at) for a in alerts]
        start = since or (min(times) - timedelta(minutes=15))
        end = until or (max(times) + timedelta(minutes=15))
        expanded = _window_events(db, endpoint_ids, start, end, tenant_id, limit=MAX_GRAPH_EVENTS)
        merged = {e.id: e for e in events}
        for e in expanded:
            merged.setdefault(e.id, e)
        events = sorted(merged.values(), key=lambda e: as_utc(e.occurred_at))[:MAX_GRAPH_EVENTS]
    else:
        statement = select(Event).where(Event.tenant_id == tenant_id)
        if endpoint_id is not None:
            statement = statement.where(Event.endpoint_id == endpoint_id)
        if since is not None:
            statement = statement.where(Event.occurred_at >= since)
        else:
            statement = statement.where(Event.occurred_at >= datetime.now(timezone.utc) - timedelta(days=7))
        if until is not None:
            statement = statement.where(Event.occurred_at <= until)
        events = list(
            db.scalars(statement.order_by(Event.occurred_at.desc()).limit(min(MAX_GRAPH_EVENTS, max(1, limit)))).all()
        )
        events.reverse()
        if endpoint_id is not None:
            ep = db.get(Endpoint, endpoint_id)
            if ep is not None and ep.tenant_id == tenant_id:
                endpoints[str(ep.id)] = ep
        # named alerts for the involved endpoints
        endpoint_ids = {e.endpoint_id for e in events}
        if endpoint_ids:
            alerts = list(
                db.scalars(
                    select(Alert)
                    .where(Alert.tenant_id == tenant_id, Alert.endpoint_id.in_(list(endpoint_ids)))
                    .order_by(Alert.created_at.desc())
                    .limit(100)
                ).all()
            )

    for eid in {e.endpoint_id for e in events} | {a.endpoint_id for a in alerts}:
        if str(eid) not in endpoints:
            ep = db.get(Endpoint, eid)
            if ep is not None and ep.tenant_id == tenant_id:
                endpoints[str(eid)] = ep

    builder = _GraphBuilder()
    for event in events:
        ents = _event_entities(event)
        host = builder.node("host", endpoints.get(str(event.endpoint_id)).hostname if endpoints.get(str(event.endpoint_id)) else str(event.endpoint_id), endpoint_id=str(event.endpoint_id))
        process_node = None
        if ents["process"]:
            label = f"{ents['process']}" + (f" [{ents['pid']}]" if ents["pid"] is not None else "")
            process_node = builder.node("process", label, pid=ents["pid"], cmdline=str(ents["cmdline"] or "")[:300])
            builder.edge(host, process_node, "ran")
        user_node = builder.node("user", str(ents["user"])) if ents["user"] else None
        if user_node:
            builder.edge(user_node, process_node or host, "executed" if process_node else "used_host")
        ip_node = builder.node("ip", str(ents["ip"])) if ents["ip"] else None
        if ip_node:
            builder.edge(process_node or host, ip_node, "connected")
        domain_node = builder.node("domain", str(ents["domain"]).lower()) if ents["domain"] else None
        if domain_node:
            builder.edge(process_node or host, domain_node, "resolved")
            builder.edge(domain_node, ip_node, "resolved_to")
        file_node = builder.node("file", str(ents["file"])[:300]) if ents["file"] else None
        if file_node:
            builder.edge(process_node or host, file_node, "touched")
            if ents["hash"]:
                hash_node = builder.node("hash", str(ents["hash"]).lower())
                builder.edge(file_node, hash_node, "has_hash")
        if ents["hash"] and not file_node:
            hash_node = builder.node("hash", str(ents["hash"]).lower())
            builder.edge(process_node or host, hash_node, "has_hash")

    for alert in alerts:
        host = builder.nodes.get("host:" + (endpoints[str(alert.endpoint_id)].hostname if endpoints.get(str(alert.endpoint_id)) else str(alert.endpoint_id)))
        alert_node = builder.node("alert", alert.title[:160], alert_id=str(alert.id), severity=alert.severity)
        if host:
            builder.edge(alert_node, host["id"], "fired_on")
        for eid in _as_uuid_list(alert.event_ids or []):
            event = next((e for e in events if e.id == eid), None)
            if event is None:
                continue
            ents = _event_entities(event)
            candidates = []
            if ents["process"]:
                candidates.append("process:" + str(ents["process"]))
                if ents["pid"] is not None:
                    candidates.append(f"process:{ents['process']} [{ents['pid']}]")
            if ents["ip"]:
                candidates.append("ip:" + str(ents["ip"]))
            if ents["domain"]:
                candidates.append("domain:" + str(ents["domain"]).lower())
            if ents["file"]:
                candidates.append("file:" + str(ents["file"])[:300])
            for cid in candidates:
                if cid in builder.nodes:
                    builder.edge(alert_node, cid, "references")
                    break

    nodes = sorted(builder.nodes.values(), key=lambda n: (-n["count"], n["id"]))
    edges = sorted(builder.edges.values(), key=lambda e: (-e["count"], e["relation"]))
    return {
        "nodes": nodes,
        "edges": edges,
        "event_count": len(events),
        "alert_count": len(alerts),
        "truncated": len(builder.nodes) >= MAX_GRAPH_NODES,
    }


def entity_details(
    db: Session, *, tenant_id: str, node_type: str, value: str, limit: int = 100
) -> dict[str, Any]:
    """Return alerts and events related to one graph node value."""
    value = value.strip()
    if not value or len(value) > 300:
        raise BadRequestError("A non-empty entity value is required.")
    lowered = value.lower()
    events = list(
        db.scalars(
            select(Event)
            .where(Event.tenant_id == tenant_id)
            .order_by(Event.occurred_at.desc())
            .limit(2000)
        ).all()
    )
    related: list[dict[str, Any]] = []
    matched_endpoints: set[uuid.UUID] = set()
    for event in events:
        ents = _event_entities(event)
        haystack = {
            "host": None,
            "user": str(ents["user"] or "").lower(),
            "ip": str(ents["ip"] or "").lower(),
            "domain": str(ents["domain"] or "").lower(),
            "process": str(ents["process"] or "").lower(),
            "file": str(ents["file"] or "").lower(),
            "hash": str(ents["hash"] or "").lower(),
            "alert": "",
        }
        if node_type == "host":
            ep = db.get(Endpoint, event.endpoint_id)
            haystack["host"] = (ep.hostname if ep else "").lower()
        if node_type == "process" and ents["pid"] is not None:
            matches = lowered in haystack["process"] or lowered == f"{haystack['process']} [{ents['pid']}]"
        else:
            matches = lowered in haystack.get(node_type, "")
        if matches:
            related.append(
                {
                    "id": str(event.id),
                    "event_id": event.event_id,
                    "endpoint_id": str(event.endpoint_id),
                    "event_type": event.event_type,
                    "category": event.category,
                    "occurred_at": as_utc(event.occurred_at).isoformat(),
                    "payload": event.payload,
                }
            )
            matched_endpoints.add(event.endpoint_id)
            if len(related) >= limit:
                break
    alert_rows = db.scalars(
        select(Alert).where(Alert.tenant_id == tenant_id).order_by(Alert.created_at.desc()).limit(500)
    ).all()
    related_alerts = []
    for alert in alert_rows:
        if alert.endpoint_id in matched_endpoints or lowered in alert.title.lower() or lowered in alert.rule_id.lower():
            related_alerts.append(
                {
                    "id": str(alert.id),
                    "title": alert.title,
                    "severity": alert.severity,
                    "status": alert.status,
                    "rule_id": alert.rule_id,
                    "endpoint_id": str(alert.endpoint_id),
                    "created_at": as_utc(alert.created_at).isoformat(),
                }
            )
            if len(related_alerts) >= 50:
                break
    return {
        "node_type": node_type,
        "value": value,
        "events": related,
        "alerts": related_alerts,
    }
