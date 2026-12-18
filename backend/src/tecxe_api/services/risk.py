"""Phase 53: explainable risk scores for endpoints and users.

Score = sum of components, capped at 100. Every component is listed with its
reason, so an analyst can see exactly why a host ranks high.

- open alerts: severity weight x confidence, halved every 3 days of age
- vulnerabilities: per open vuln by severity (capped)
- agent integrity: tampering or a heartbeat gap adds a fixed amount
- anomalies: open anomaly alerts are already counted as alerts
"""

from __future__ import annotations

import math
from collections import defaultdict
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from tecxe_api.db.base import as_utc, utcnow
from tecxe_api.models import Alert, Endpoint, EndpointHealth, Vulnerability

SEVERITY_WEIGHT = {"informational": 1, "low": 4, "medium": 10, "high": 20, "critical": 35}
VULN_WEIGHT = {"low": 0.5, "medium": 1.5, "high": 4, "critical": 8}
VULN_CAP = 25
HALF_LIFE_DAYS = 3.0
OPEN = ("new", "acknowledged", "investigating")


def _decay(age_days: float) -> float:
    return math.pow(0.5, max(0.0, age_days) / HALF_LIFE_DAYS)


def _level(score: float) -> str:
    return "critical" if score >= 75 else "high" if score >= 50 else "medium" if score >= 25 else "low"


def endpoint_scores(db: Session, limit: int = 100) -> list[dict[str, Any]]:
    now = utcnow()
    components: dict[Any, list[dict[str, Any]]] = defaultdict(list)
    for alert in db.scalars(select(Alert).where(Alert.status.in_(OPEN))).all():
        age = (now - as_utc(alert.created_at)).total_seconds() / 86400
        points = SEVERITY_WEIGHT.get(alert.severity, 5) * (alert.confidence / 100) * _decay(age)
        components[alert.endpoint_id].append(
            {"kind": "alert", "points": points, "reason": f"{alert.severity} alert: {alert.title}", "ref": str(alert.id)}
        )
    vuln_points: dict[Any, float] = defaultdict(float)
    vuln_count: dict[Any, int] = defaultdict(int)
    for v in db.scalars(select(Vulnerability)).all():
        vuln_points[v.endpoint_id] += VULN_WEIGHT.get(v.severity, 1)
        vuln_count[v.endpoint_id] += 1
    for endpoint_id, pts in vuln_points.items():
        components[endpoint_id].append(
            {"kind": "vulnerabilities", "points": min(VULN_CAP, pts), "reason": f"{vuln_count[endpoint_id]} known vulnerabilities"}
        )
    endpoints = {e.id: e for e in db.scalars(select(Endpoint)).all()}
    for endpoint_id in endpoints:
        latest = db.scalar(
            select(EndpointHealth).where(EndpointHealth.endpoint_id == endpoint_id).order_by(EndpointHealth.recorded_at.desc()).limit(1)
        )
        state = ((latest.integrity if latest else None) or {}).get("status")
        if state and state != "ok":
            components[endpoint_id].append({"kind": "integrity", "points": 30, "reason": f"agent integrity: {state}"})

    rows = []
    for endpoint_id, endpoint in endpoints.items():
        parts = sorted(components.get(endpoint_id, []), key=lambda c: -c["points"])
        score = min(100.0, sum(c["points"] for c in parts))
        rows.append(
            {
                "endpoint_id": str(endpoint_id),
                "hostname": endpoint.hostname,
                "score": round(score, 1),
                "level": _level(score),
                "components": [{**c, "points": round(c["points"], 1)} for c in parts[:10]],
            }
        )
    rows.sort(key=lambda r: -r["score"])
    return rows[:limit]


def _alert_user(alert: Alert) -> str | None:
    evidence = alert.evidence or {}
    if evidence.get("group_value") and alert.category == "account":
        return str(evidence["group_value"])
    for ev in evidence.get("events") or []:
        user = (ev.get("payload") or {}).get("username")
        if user:
            return str(user).lower()
    return None


def user_scores(db: Session, limit: int = 100) -> list[dict[str, Any]]:
    now = utcnow()
    comps: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for alert in db.scalars(select(Alert).where(Alert.status.in_(OPEN))).all():
        user = _alert_user(alert)
        if not user:
            continue
        age = (now - as_utc(alert.created_at)).total_seconds() / 86400
        comps[user].append(
            {
                "kind": "alert",
                "points": round(SEVERITY_WEIGHT.get(alert.severity, 5) * (alert.confidence / 100) * _decay(age), 1),
                "reason": f"{alert.severity} alert: {alert.title}",
                "ref": str(alert.id),
            }
        )
    rows = []
    for user, parts in comps.items():
        score = min(100.0, sum(c["points"] for c in parts))
        rows.append({"username": user, "score": round(score, 1), "level": _level(score), "components": parts[:10]})
    rows.sort(key=lambda r: -r["score"])
    return rows[:limit]
