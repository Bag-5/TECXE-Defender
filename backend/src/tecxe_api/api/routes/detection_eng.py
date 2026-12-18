"""Detection engineering API: rules as code (50), Sigma import (45), rule tests and
attack simulation (51), suppressions and false-positive rates (52), ATT&CK coverage (47)."""

from __future__ import annotations

import uuid
from collections import defaultdict
from datetime import datetime, timedelta
from typing import Any, Literal

from fastapi import APIRouter, Depends, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from tecxe_api.api.deps import client_ip, get_db, require_permission
from tecxe_api.core.errors import BadRequestError, ConflictError, ForbiddenError, NotFoundError
from tecxe_api.db.base import utcnow
from tecxe_api.detection.attack import TACTICS, technique_info
from tecxe_api.detection.rules import RULES, RULES_BY_ID, condition_matches_event, rule_from_dict
from tecxe_api.detection.sigma import SigmaError, compile_sigma
from tecxe_api.detection.simulation import run_scenarios
from tecxe_api.models import (
    Alert,
    Detection,
    DetectionRule,
    DetectionRuleVersion,
    Suppression,
    User,
)
from tecxe_api.services.audit import record_audit

router = APIRouter(tags=["detection-engineering"])

RuleStatus = Literal["draft", "shadow", "active", "disabled"]


class RuleTest(BaseModel):
    event_type: str = Field(min_length=1, max_length=100)
    payload: dict = Field(default_factory=dict)
    expect: bool = True


class RuleCreate(BaseModel):
    id: str | None = Field(default=None, pattern=r"^[A-Za-z0-9._-]{3,100}$")
    sigma_yaml: str | None = Field(default=None, max_length=50_000)
    definition: dict | None = None
    tests: list[RuleTest] = Field(default_factory=list, max_length=50)
    change_note: str = Field(default="", max_length=500)


class RuleUpdate(BaseModel):
    sigma_yaml: str | None = Field(default=None, max_length=50_000)
    definition: dict | None = None
    tests: list[RuleTest] | None = Field(default=None, max_length=50)
    change_note: str = Field(default="", max_length=500)


class RuleStatusChange(BaseModel):
    status: RuleStatus
    change_note: str = Field(default="", max_length=500)


class SuppressionCreate(BaseModel):
    rule_id: str | None = Field(default=None, max_length=100)
    endpoint_id: uuid.UUID | None = None
    match: dict[str, str] = Field(default_factory=dict)
    reason: str = Field(min_length=3, max_length=500)
    expires_at: datetime | None = None


def _build_definition(body: RuleCreate | RuleUpdate, rule_id: str) -> tuple[dict, str | None, str]:
    if body.sigma_yaml:
        try:
            return compile_sigma(body.sigma_yaml, rule_id), body.sigma_yaml, "sigma"
        except SigmaError as exc:
            raise BadRequestError(f"Sigma rule rejected: {exc}") from exc
    if body.definition:
        definition = {**body.definition, "id": rule_id}
        kind = (definition.get("condition") or {}).get("kind")
        if kind not in ("indicator", "threshold", "sigma", "sequence", "event_type"):
            raise BadRequestError("definition.condition.kind is not supported")
        try:
            rule_from_dict(definition)
        except (KeyError, TypeError, ValueError) as exc:
            raise BadRequestError(f"invalid rule definition: {exc}") from exc
        return definition, None, "native"
    raise BadRequestError("Provide sigma_yaml or definition.")


def run_rule_tests(definition: dict, tests: list[dict]) -> list[dict[str, Any]]:
    rule = rule_from_dict(definition)
    results = []
    for i, test in enumerate(tests):
        kind = rule.condition.get("kind")
        if kind in ("threshold", "sequence"):
            results.append({"index": i, "passed": None, "detail": f"{kind} rules are covered by simulation, not unit tests"})
            continue
        got = condition_matches_event(rule, str(test.get("event_type")), dict(test.get("payload") or {}))
        results.append({"index": i, "passed": got == bool(test.get("expect", True)), "matched": got})
    return results


def _rule_out(row: DetectionRule) -> dict[str, Any]:
    return {
        "id": row.id, "name": row.name, "version": row.version, "status": row.status, "source": row.source,
        "definition": row.definition, "sigma_yaml": row.sigma_yaml, "tests": row.tests,
        "created_by_id": str(row.created_by_id) if row.created_by_id else None,
        "approved_by_id": str(row.approved_by_id) if row.approved_by_id else None,
        "created_at": row.created_at, "updated_at": row.updated_at,
    }


def _snapshot(db: Session, row: DetectionRule, user: User, note: str) -> None:
    db.add(DetectionRuleVersion(rule_id=row.id, version=row.version, status=row.status, definition=row.definition,
                                sigma_yaml=row.sigma_yaml, change_note=note, changed_by_id=user.id))


@router.get("/rules")
def list_rules(_: User = Depends(require_permission("rules:read")), db: Session = Depends(get_db)) -> list[dict[str, Any]]:
    rows = {r.id: r for r in db.scalars(select(DetectionRule)).all()}
    out = []
    for rule in RULES:
        row = rows.pop(rule.id, None)
        out.append({**rule.to_dict(), "status": row.status if row else "active", "source": "builtin", "version": row.version if row else 1})
    for row in rows.values():
        out.append({**(row.definition or {}), "id": row.id, "name": row.name, "status": row.status, "source": row.source, "version": row.version})
    return out


@router.get("/rules/{rule_id}")
def get_rule(rule_id: str, _: User = Depends(require_permission("rules:read")), db: Session = Depends(get_db)) -> dict[str, Any]:
    row = db.get(DetectionRule, rule_id)
    if row is None:
        builtin = RULES_BY_ID.get(rule_id)
        if builtin is None:
            raise NotFoundError("Rule not found.")
        return {**builtin.to_dict(), "status": "active", "source": "builtin", "version": 1, "history": []}
    history = db.scalars(select(DetectionRuleVersion).where(DetectionRuleVersion.rule_id == rule_id).order_by(DetectionRuleVersion.version.desc())).all()
    return {**_rule_out(row), "history": [
        {"version": h.version, "status": h.status, "change_note": h.change_note, "changed_by_id": str(h.changed_by_id) if h.changed_by_id else None, "created_at": h.created_at}
        for h in history
    ]}


@router.post("/rules", status_code=201)
def create_rule(body: RuleCreate, request: Request, user: User = Depends(require_permission("rules:write")), db: Session = Depends(get_db)) -> dict[str, Any]:
    rule_id = body.id or f"CUST-{uuid.uuid4().hex[:8].upper()}"
    if rule_id in RULES_BY_ID or db.get(DetectionRule, rule_id) is not None:
        raise ConflictError("A rule with this id already exists.")
    definition, sigma, source = _build_definition(body, rule_id)
    tests = [t.model_dump() for t in body.tests]
    failures = [r for r in run_rule_tests(definition, tests) if r["passed"] is False]
    if failures:
        raise BadRequestError("Rule tests failed.", details={"failures": failures})
    now = utcnow()
    row = DetectionRule(id=rule_id, name=definition.get("name", rule_id)[:200], version=1, status="draft", source=source,
                        definition=definition, sigma_yaml=sigma, tests=tests, created_by_id=user.id, created_at=now, updated_at=now)
    db.add(row)
    db.flush()
    _snapshot(db, row, user, body.change_note or "created")
    record_audit(db, actor_type="user", actor_id=str(user.id), action="rule.created", target_type="rule", target_id=rule_id, ip_address=client_ip(request), user_id=user.id)
    db.commit()
    return _rule_out(row)


@router.put("/rules/{rule_id}")
def update_rule(rule_id: str, body: RuleUpdate, request: Request, user: User = Depends(require_permission("rules:write")), db: Session = Depends(get_db)) -> dict[str, Any]:
    row = db.get(DetectionRule, rule_id)
    if row is None or row.source == "builtin":
        raise NotFoundError("Custom rule not found.")
    if body.sigma_yaml or body.definition:
        row.definition, row.sigma_yaml, row.source = _build_definition(body, rule_id)
        row.name = row.definition.get("name", rule_id)[:200]
    if body.tests is not None:
        row.tests = [t.model_dump() for t in body.tests]
    failures = [r for r in run_rule_tests(row.definition, row.tests) if r["passed"] is False]
    if failures:
        raise BadRequestError("Rule tests failed.", details={"failures": failures})
    row.version += 1
    # Any content change sends the rule back through review.
    if row.status == "active":
        row.status = "shadow"
    row.approved_by_id = None
    row.updated_at = utcnow()
    _snapshot(db, row, user, body.change_note or "updated")
    record_audit(db, actor_type="user", actor_id=str(user.id), action="rule.updated", target_type="rule", target_id=rule_id, ip_address=client_ip(request), user_id=user.id, details={"version": row.version})
    db.commit()
    return _rule_out(row)


@router.post("/rules/{rule_id}/status")
def change_rule_status(rule_id: str, body: RuleStatusChange, request: Request, user: User = Depends(require_permission("rules:write")), db: Session = Depends(get_db)) -> dict[str, Any]:
    settings = request.app.state.settings
    row = db.get(DetectionRule, rule_id)
    created = False
    if row is None:
        builtin = RULES_BY_ID.get(rule_id)
        if builtin is None:
            raise NotFoundError("Rule not found.")
        row = DetectionRule(id=rule_id, name=builtin.name, version=1, status="active", source="builtin", definition={}, tests=[])
        db.add(row)
        db.flush()
        created = True
    if body.status == "active":
        from tecxe_api.core.security import role_has_permission

        if not role_has_permission(user.role, "rules:approve"):
            raise ForbiddenError(details={"required_permission": "rules:approve"})
        if row.source != "builtin" and row.created_by_id == user.id and not settings.rule_self_approval:
            raise ForbiddenError("A different administrator must approve activation of this rule.")
        row.approved_by_id = user.id
    if row.status == body.status:
        db.rollback()
        return {"id": row.id, "status": row.status, "version": row.version}
    if not created:
        row.version += 1  # every history entry gets its own version
    row.status = body.status
    row.updated_at = utcnow()
    _snapshot(db, row, user, body.change_note or f"status -> {body.status}")
    record_audit(db, actor_type="user", actor_id=str(user.id), action="rule.status_changed", target_type="rule", target_id=rule_id, ip_address=client_ip(request), user_id=user.id, details={"status": body.status})
    db.commit()
    return {"id": row.id, "status": row.status, "version": row.version}


@router.post("/rules/{rule_id}/test")
def test_rule(rule_id: str, _: User = Depends(require_permission("rules:read")), db: Session = Depends(get_db)) -> dict[str, Any]:
    row = db.get(DetectionRule, rule_id)
    if row is None or not row.definition:
        raise NotFoundError("Custom rule not found.")
    results = run_rule_tests(row.definition, row.tests)
    return {"rule_id": rule_id, "results": results, "passed": all(r["passed"] is not False for r in results)}


@router.post("/rules/sigma/validate")
def validate_sigma(body: dict, _: User = Depends(require_permission("rules:read"))) -> dict[str, Any]:
    try:
        return {"valid": True, "definition": compile_sigma(str(body.get("sigma_yaml") or ""))}
    except SigmaError as exc:
        return {"valid": False, "error": str(exc)}


@router.post("/detection/simulate")
def simulate(_: User = Depends(require_permission("rules:write"))) -> dict[str, Any]:
    results = run_scenarios()
    return {"scenarios": results, "passed": sum(r["passed"] for r in results), "total": len(results)}


@router.get("/rules-stats")
def rule_stats(days: int = Query(default=30, ge=1, le=365), _: User = Depends(require_permission("rules:read")), db: Session = Depends(get_db)) -> list[dict[str, Any]]:
    """Phase 52: per-rule alert volume and false-positive rate."""
    since = utcnow() - timedelta(days=days)
    rows = db.execute(select(Alert.rule_id, Alert.status, func.count()).where(Alert.created_at >= since).group_by(Alert.rule_id, Alert.status)).all()
    stats: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    for rule_id, status, count in rows:
        stats[rule_id][status] += count
    shadow = dict(db.execute(select(Detection.rule_id, func.count()).where(Detection.created_at >= since).group_by(Detection.rule_id)).all())
    out = []
    for rule_id in sorted(set(stats) | set(shadow)):
        s = stats.get(rule_id, {})
        total = sum(s.values())
        closed = s.get("resolved", 0) + s.get("false_positive", 0)
        out.append({
            "rule_id": rule_id, "alerts": total, "detections": shadow.get(rule_id, 0),
            "false_positive": s.get("false_positive", 0),
            "false_positive_rate": round(s.get("false_positive", 0) / closed, 3) if closed else None,
        })
    return out


# ------------------------------------------------------------------ suppressions
def _sup_out(s: Suppression) -> dict[str, Any]:
    return {"id": str(s.id), "rule_id": s.rule_id, "endpoint_id": str(s.endpoint_id) if s.endpoint_id else None, "match": s.match,
            "reason": s.reason, "expires_at": s.expires_at, "hit_count": s.hit_count, "created_at": s.created_at}


@router.get("/suppressions")
def list_suppressions(_: User = Depends(require_permission("rules:read")), db: Session = Depends(get_db)) -> list[dict[str, Any]]:
    return [_sup_out(s) for s in db.scalars(select(Suppression).order_by(Suppression.created_at.desc())).all()]


@router.post("/suppressions", status_code=201)
def create_suppression(body: SuppressionCreate, request: Request, user: User = Depends(require_permission("rules:write")), db: Session = Depends(get_db)) -> dict[str, Any]:
    if not body.rule_id and not body.endpoint_id and not body.match:
        raise BadRequestError("A suppression must be scoped by rule, endpoint, or field match.")
    if body.expires_at is None and not body.rule_id:
        raise BadRequestError("Suppressions without a rule must have an expiry.")
    sup = Suppression(rule_id=body.rule_id, endpoint_id=body.endpoint_id, match=body.match, reason=body.reason,
                      expires_at=body.expires_at, created_by_id=user.id)
    db.add(sup)
    db.flush()
    record_audit(db, actor_type="user", actor_id=str(user.id), action="suppression.created", target_type="suppression", target_id=str(sup.id), ip_address=client_ip(request), user_id=user.id, details={"rule_id": body.rule_id, "reason": body.reason})
    db.commit()
    return _sup_out(sup)


@router.delete("/suppressions/{suppression_id}", status_code=204)
def delete_suppression(suppression_id: uuid.UUID, request: Request, user: User = Depends(require_permission("rules:write")), db: Session = Depends(get_db)) -> None:
    sup = db.get(Suppression, suppression_id)
    if sup is None:
        raise NotFoundError("Suppression not found.")
    db.delete(sup)
    record_audit(db, actor_type="user", actor_id=str(user.id), action="suppression.deleted", target_type="suppression", target_id=str(suppression_id), ip_address=client_ip(request), user_id=user.id)
    db.commit()


# ------------------------------------------------------------------ ATT&CK coverage
@router.get("/attack/coverage")
def attack_coverage(days: int = Query(default=30, ge=1, le=365), _: User = Depends(require_permission("rules:read")), db: Session = Depends(get_db)) -> dict[str, Any]:
    from tecxe_api.services.detection_engine import load_rules

    since = utcnow() - timedelta(days=days)
    hits: dict[str, int] = defaultdict(int)
    for techniques in db.scalars(select(Alert.techniques).where(Alert.created_at >= since)).all():
        for t in techniques or []:
            hits[str(t).upper()] += 1
    cells: dict[str, dict[str, Any]] = {}
    for rule, mode in load_rules(db):
        for t in rule.techniques:
            name, tactics = technique_info(t)
            cell = cells.setdefault(t.upper(), {"technique": t.upper(), "name": name, "tactics": list(tactics), "rules": [], "hits": hits.get(t.upper(), 0)})
            cell["rules"].append({"id": rule.id, "name": rule.name, "mode": mode})
    matrix = []
    for tactic_id, tactic_name in TACTICS:
        techs = sorted((c for c in cells.values() if tactic_id in c["tactics"]), key=lambda c: c["technique"])
        matrix.append({"tactic": tactic_id, "name": tactic_name, "techniques": techs})
    return {"tactics": matrix, "techniques_covered": len(cells), "window_days": days}
