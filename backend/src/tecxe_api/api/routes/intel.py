"""Threat intel (54-55), enrichment (56), vulnerabilities (57), risk (53),
sandbox (58), and agent administration (37, 38, 44) APIs."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Literal

from fastapi import APIRouter, Depends, Query, Request
from pydantic import BaseModel, Field, HttpUrl
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from tecxe_api.api.deps import client_ip, get_db, require_permission
from tecxe_api.core.errors import BadRequestError, ConflictError, ForbiddenError, NotFoundError
from tecxe_api.db.base import utcnow
from tecxe_api.models import (
    AgentUpdateManifest,
    Alert,
    Endpoint,
    IntelFeed,
    Ioc,
    SandboxSubmission,
    SoftwareItem,
    User,
    Vulnerability,
)
from tecxe_api.services import agent_ops, enrichment, jobs, risk, sandbox
from tecxe_api.services.annotate import classify, normalize_ioc, observables
from tecxe_api.services.audit import record_audit
from tecxe_api.services.intel import retro_match, upsert_iocs

router = APIRouter(tags=["intel"])

IocType = Literal["sha256", "sha1", "md5", "ipv4", "ipv6", "domain", "url"]


def _audit(db: Session, user: User, request: Request, action: str, target_type: str, target_id: str, details: dict | None = None) -> None:
    record_audit(db, actor_type="user", actor_id=str(user.id), action=action, target_type=target_type, target_id=target_id,
                 ip_address=client_ip(request), user_id=user.id, details=details or {})


# ------------------------------------------------------------------ feeds (54)
class FeedIn(BaseModel):
    name: str = Field(min_length=2, max_length=100)
    url: HttpUrl
    format: Literal["txt", "csv", "stix"]
    default_type: IocType | None = None
    confidence: int = Field(default=70, ge=0, le=100)
    ttl_days: int = Field(default=30, ge=1, le=365)
    interval_hours: int = Field(default=12, ge=1, le=168)
    enabled: bool = True


def _feed_out(f: IntelFeed) -> dict[str, Any]:
    return {"id": str(f.id), "name": f.name, "url": f.url, "format": f.format, "default_type": f.default_type,
            "confidence": f.confidence, "ttl_days": f.ttl_days, "interval_hours": f.interval_hours, "enabled": f.enabled,
            "last_fetched_at": f.last_fetched_at, "last_status": f.last_status, "last_count": f.last_count}


@router.get("/intel/feeds")
def list_feeds(_: User = Depends(require_permission("intel:read")), db: Session = Depends(get_db)) -> list[dict[str, Any]]:
    return [_feed_out(f) for f in db.scalars(select(IntelFeed).order_by(IntelFeed.name)).all()]


@router.post("/intel/feeds", status_code=201)
def create_feed(body: FeedIn, request: Request, user: User = Depends(require_permission("intel:write")), db: Session = Depends(get_db)) -> dict[str, Any]:
    if user.role != "admin":
        raise ForbiddenError("Only administrators can add feeds, because the server will fetch the URL.")
    if db.scalar(select(IntelFeed).where(IntelFeed.name == body.name)):
        raise ConflictError("A feed with this name exists.")
    feed = IntelFeed(**{**body.model_dump(), "url": str(body.url)})
    db.add(feed)
    db.flush()
    _audit(db, user, request, "intel.feed_created", "intel_feed", str(feed.id), {"url": str(body.url)})
    db.commit()
    return _feed_out(feed)


@router.post("/intel/feeds/refresh", status_code=202)
def refresh_feeds(user: User = Depends(require_permission("intel:write")), db: Session = Depends(get_db)) -> dict[str, Any]:
    job = jobs.enqueue(db, "intel.refresh_feeds", {"force": True})
    db.commit()
    return {"job_id": str(job.id), "note": "Runs on the background worker (JOB_WORKER_ENABLED)."}


@router.delete("/intel/feeds/{feed_id}", status_code=204)
def delete_feed(feed_id: uuid.UUID, request: Request, user: User = Depends(require_permission("intel:write")), db: Session = Depends(get_db)) -> None:
    feed = db.get(IntelFeed, feed_id)
    if feed is None:
        raise NotFoundError("Feed not found.")
    for ioc in db.scalars(select(Ioc).where(Ioc.source == f"feed:{feed.name}")).all():
        db.delete(ioc)
    db.delete(feed)
    _audit(db, user, request, "intel.feed_deleted", "intel_feed", str(feed_id))
    db.commit()


# ------------------------------------------------------------------ IOCs (55)
class IocIn(BaseModel):
    value: str = Field(min_length=3, max_length=1000)
    type: IocType | None = None
    confidence: int = Field(default=80, ge=0, le=100)
    severity: Literal["low", "medium", "high", "critical"] = "high"
    description: str = Field(default="", max_length=500)
    expires_at: datetime | None = None


class IocBulk(BaseModel):
    values: list[str] = Field(min_length=1, max_length=10_000)
    confidence: int = Field(default=70, ge=0, le=100)
    description: str = Field(default="", max_length=500)
    ttl_days: int = Field(default=30, ge=1, le=365)


def _ioc_out(i: Ioc) -> dict[str, Any]:
    return {"id": str(i.id), "type": i.type, "value": i.value, "source": i.source, "confidence": i.confidence,
            "severity": i.severity, "description": i.description, "expires_at": i.expires_at, "created_at": i.created_at}


@router.get("/intel/iocs")
def list_iocs(q: str | None = Query(default=None, max_length=200), type: IocType | None = None, limit: int = Query(default=100, ge=1, le=1000),
              _: User = Depends(require_permission("intel:read")), db: Session = Depends(get_db)) -> dict[str, Any]:
    query = select(Ioc)
    if type:
        query = query.where(Ioc.type == type)
    if q:
        query = query.where(Ioc.value.contains(q.lower()))
    total = db.scalar(select(func.count()).select_from(query.subquery()))
    rows = db.scalars(query.order_by(Ioc.created_at.desc()).limit(limit)).all()
    return {"total": total, "items": [_ioc_out(i) for i in rows]}


@router.post("/intel/iocs", status_code=201)
def create_ioc(body: IocIn, request: Request, user: User = Depends(require_permission("intel:write")), db: Session = Depends(get_db)) -> dict[str, Any]:
    kind = body.type or classify(body.value)
    if kind is None:
        raise BadRequestError("Cannot determine the indicator type; pass `type`.")
    value = normalize_ioc(kind, body.value)
    if db.scalar(select(Ioc).where(Ioc.type == kind, Ioc.value == value, Ioc.source == "manual")):
        raise ConflictError("Indicator already exists.")
    ioc = Ioc(type=kind, value=value, source="manual", confidence=body.confidence, severity=body.severity,
              description=body.description, expires_at=body.expires_at)
    db.add(ioc)
    db.flush()
    _audit(db, user, request, "intel.ioc_created", "ioc", str(ioc.id), {"type": kind})
    db.commit()
    return _ioc_out(ioc)


@router.post("/intel/iocs/bulk")
def bulk_iocs(body: IocBulk, request: Request, user: User = Depends(require_permission("intel:write")), db: Session = Depends(get_db)) -> dict[str, Any]:
    items = [(k, normalize_ioc(k, v), body.description) for v in body.values if (k := classify(v))]
    total, new = upsert_iocs(db, items, source="manual", confidence=body.confidence, ttl_days=body.ttl_days)
    _audit(db, user, request, "intel.iocs_imported", "ioc", "bulk", {"total": total, "new": new})
    db.commit()
    return {"accepted": total, "new": new, "rejected": len(body.values) - total}


@router.delete("/intel/iocs/{ioc_id}", status_code=204)
def delete_ioc(ioc_id: uuid.UUID, request: Request, user: User = Depends(require_permission("intel:write")), db: Session = Depends(get_db)) -> None:
    ioc = db.get(Ioc, ioc_id)
    if ioc is None:
        raise NotFoundError("Indicator not found.")
    db.delete(ioc)
    _audit(db, user, request, "intel.ioc_deleted", "ioc", str(ioc_id))
    db.commit()


@router.post("/intel/retro-match")
def run_retro_match(days: int = Query(default=7, ge=1, le=30), user: User = Depends(require_permission("intel:write")), db: Session = Depends(get_db)) -> dict[str, Any]:
    return retro_match(db, days)


# ------------------------------------------------------------------ enrichment (56)
@router.get("/enrichment")
def enrich_value(request: Request, value: str = Query(min_length=3, max_length=1000), type: IocType | None = None, external: bool = False,
                 _: User = Depends(require_permission("intel:read")), db: Session = Depends(get_db)) -> dict[str, Any]:
    try:
        return enrichment.enrich(db, request.app.state.settings, type, value, external=external)
    except ValueError as exc:
        raise BadRequestError(str(exc)) from exc


@router.get("/alerts/{alert_id}/enrichment")
def enrich_alert(alert_id: uuid.UUID, request: Request, external: bool = False,
                 _: User = Depends(require_permission("intel:read")), db: Session = Depends(get_db)) -> dict[str, Any]:
    alert = db.get(Alert, alert_id)
    if alert is None:
        raise NotFoundError("Alert not found.")
    found: set[tuple[str, str]] = set()
    for ev in (alert.evidence or {}).get("events") or []:
        found |= observables(ev.get("payload") or {})
    settings = request.app.state.settings
    return {"alert_id": str(alert_id), "observables": [
        enrichment.enrich(db, settings, kind, value, external=external) for kind, value in sorted(found)[:20]
    ]}


# ------------------------------------------------------------------ vulnerabilities (57)
@router.get("/vulnerabilities")
def list_vulns(severity: str | None = None, endpoint_id: uuid.UUID | None = None, limit: int = Query(default=200, ge=1, le=1000),
               _: User = Depends(require_permission("vulns:read")), db: Session = Depends(get_db)) -> list[dict[str, Any]]:
    query = select(Vulnerability, Endpoint.hostname).join(Endpoint, Endpoint.id == Vulnerability.endpoint_id)
    if severity:
        query = query.where(Vulnerability.severity == severity)
    if endpoint_id:
        query = query.where(Vulnerability.endpoint_id == endpoint_id)
    rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    rows = db.execute(query.limit(limit)).all()
    out = [{"id": str(v.id), "endpoint_id": str(v.endpoint_id), "hostname": host, "software": v.software_name, "version": v.software_version,
            "vuln_id": v.vuln_id, "aliases": v.aliases, "summary": v.summary, "severity": v.severity, "cvss": v.cvss, "last_seen": v.last_seen}
           for v, host in rows]
    return sorted(out, key=lambda r: (rank.get(r["severity"], 9), -(r["cvss"] or 0)))


@router.get("/vulnerabilities/summary")
def vuln_summary(request: Request, _: User = Depends(require_permission("vulns:read")), db: Session = Depends(get_db)) -> dict[str, Any]:
    by_sev = dict(db.execute(select(Vulnerability.severity, func.count()).group_by(Vulnerability.severity)).all())
    hosts = db.execute(
        select(Endpoint.id, Endpoint.hostname, func.count(Vulnerability.id)).join(Vulnerability, Vulnerability.endpoint_id == Endpoint.id)
        .group_by(Endpoint.id, Endpoint.hostname).order_by(func.count(Vulnerability.id).desc()).limit(20)
    ).all()
    eco = dict(db.execute(select(SoftwareItem.ecosystem, func.count()).group_by(SoftwareItem.ecosystem)).all())
    return {
        "by_severity": by_sev,
        "top_hosts": [{"endpoint_id": str(i), "hostname": h, "count": c} for i, h, c in hosts],
        "inventory_by_ecosystem": eco,
        "scanning_enabled": request.app.state.settings.vuln_scan_enabled,
        "coverage_note": "CVE matching uses OSV.dev and covers Linux distribution packages; Windows and macOS applications are inventoried but not matched.",
    }


@router.get("/endpoints/{endpoint_id}/software")
def endpoint_software(endpoint_id: uuid.UUID, _: User = Depends(require_permission("vulns:read")), db: Session = Depends(get_db)) -> list[dict[str, Any]]:
    rows = db.scalars(select(SoftwareItem).where(SoftwareItem.endpoint_id == endpoint_id).order_by(SoftwareItem.name).limit(5000)).all()
    return [{"name": s.name, "version": s.version, "vendor": s.vendor, "ecosystem": s.ecosystem, "seen_at": s.seen_at} for s in rows]


@router.post("/vulnerabilities/scan", status_code=202)
def queue_vuln_scan(request: Request, user: User = Depends(require_permission("intel:write")), db: Session = Depends(get_db)) -> dict[str, Any]:
    if not request.app.state.settings.vuln_scan_enabled:
        raise BadRequestError("Vulnerability scanning is disabled (set VULN_SCAN_ENABLED=true).")
    job = jobs.enqueue(db, "vuln.scan", {})
    db.commit()
    return {"job_id": str(job.id)}


# ------------------------------------------------------------------ risk (53)
@router.get("/risk/endpoints")
def risk_endpoints(limit: int = Query(default=50, ge=1, le=500), _: User = Depends(require_permission("risk:read")), db: Session = Depends(get_db)) -> list[dict[str, Any]]:
    return risk.endpoint_scores(db, limit)


@router.get("/risk/users")
def risk_users(limit: int = Query(default=50, ge=1, le=500), _: User = Depends(require_permission("risk:read")), db: Session = Depends(get_db)) -> list[dict[str, Any]]:
    return risk.user_scores(db, limit)


# ------------------------------------------------------------------ sandbox (58)
class SandboxRequest(BaseModel):
    sha256: str = Field(pattern=r"^[A-Fa-f0-9]{64}$")
    alert_id: uuid.UUID | None = None


def _sub_out(s: SandboxSubmission) -> dict[str, Any]:
    return {"id": str(s.id), "alert_id": str(s.alert_id) if s.alert_id else None, "sha256": s.sha256, "provider": s.provider,
            "status": s.status, "verdict": s.verdict, "score": s.score, "details": s.details, "created_at": s.created_at, "updated_at": s.updated_at}


@router.get("/sandbox/submissions")
def list_submissions(_: User = Depends(require_permission("intel:read")), db: Session = Depends(get_db)) -> list[dict[str, Any]]:
    return [_sub_out(s) for s in db.scalars(select(SandboxSubmission).order_by(SandboxSubmission.created_at.desc()).limit(200)).all()]


@router.post("/sandbox/submissions", status_code=201)
def request_submission(body: SandboxRequest, request: Request, user: User = Depends(require_permission("sandbox:request")), db: Session = Depends(get_db)) -> dict[str, Any]:
    provider = sandbox.provider_name(request.app.state.settings)
    if provider is None:
        raise BadRequestError("No sandbox provider is configured (set VIRUSTOTAL_API_KEY).")
    if body.alert_id and db.get(Alert, body.alert_id) is None:
        raise NotFoundError("Alert not found.")
    sub = SandboxSubmission(sha256=body.sha256.lower(), alert_id=body.alert_id, provider=provider, requested_by_id=user.id)
    db.add(sub)
    db.flush()
    _audit(db, user, request, "sandbox.requested", "sandbox_submission", str(sub.id), {"sha256": sub.sha256})
    db.commit()
    return _sub_out(sub)


@router.post("/sandbox/submissions/{submission_id}/approve")
def approve_submission(submission_id: uuid.UUID, request: Request, user: User = Depends(require_permission("sandbox:approve")), db: Session = Depends(get_db)) -> dict[str, Any]:
    sub = db.get(SandboxSubmission, submission_id)
    if sub is None:
        raise NotFoundError("Submission not found.")
    if sub.status != "pending_approval":
        raise ConflictError("Submission is not waiting for approval.")
    if sub.requested_by_id == user.id and not request.app.state.settings.rule_self_approval:
        raise ForbiddenError("A different administrator must approve this submission.")
    sub.status, sub.approved_by_id, sub.updated_at = "approved", user.id, utcnow()
    jobs.enqueue(db, "sandbox.lookup", {"submission_id": str(sub.id)})
    _audit(db, user, request, "sandbox.approved", "sandbox_submission", str(sub.id))
    db.commit()
    return _sub_out(sub)


# ------------------------------------------------------------------ agent admin (37, 38, 44)
@router.get("/agent-policy")
def read_policy(_: User = Depends(require_permission("policies:read")), db: Session = Depends(get_db)) -> dict[str, Any]:
    return agent_ops.agent_policy_document(db)


@router.put("/agent-policy")
def write_policy(body: dict, request: Request, user: User = Depends(require_permission("policies:write")), db: Session = Depends(get_db)) -> dict[str, Any]:
    body.pop("version", None)
    try:
        definition = agent_ops.validate_policy(body)
    except (ValueError, TypeError) as exc:
        raise BadRequestError(str(exc)) from exc
    row = agent_ops.get_policy(db)
    row.definition, row.version, row.updated_at, row.updated_by_id = definition, row.version + 1, utcnow(), user.id
    _audit(db, user, request, "agent_policy.updated", "agent_policy", "default", {"version": row.version})
    db.commit()
    return agent_ops.agent_policy_document(db)


@router.post("/endpoints/{endpoint_id}/uninstall-token", status_code=201)
def create_uninstall_token(endpoint_id: uuid.UUID, request: Request, user: User = Depends(require_permission("endpoints:write")), db: Session = Depends(get_db)) -> dict[str, Any]:
    endpoint = db.get(Endpoint, endpoint_id)
    if endpoint is None:
        raise NotFoundError("Endpoint not found.")
    token = agent_ops.issue_uninstall_token(db, endpoint, user.id)
    _audit(db, user, request, "agent.uninstall_token_issued", "endpoint", str(endpoint_id))
    db.commit()
    return {"token": token, "expires_in_minutes": 60, "note": "Shown once. Run: tecxe-agent uninstall --token <token>"}


class ManifestIn(BaseModel):
    manifest: dict
    package_path: str = Field(default="", max_length=500)
    activate: bool = True


@router.post("/agent-updates", status_code=201)
def publish_update(body: ManifestIn, request: Request, user: User = Depends(require_permission("policies:write")), db: Session = Depends(get_db)) -> dict[str, Any]:
    """Publish a manifest that was signed offline. The server never holds the signing key."""
    if user.role != "admin":
        raise ForbiddenError("Only administrators can publish agent updates.")
    required = {"version", "sha256", "size", "url", "rollout_percent", "signature"}
    if missing := required - set(body.manifest):
        raise BadRequestError(f"manifest missing fields: {sorted(missing)}")
    if ".." in body.package_path or body.package_path.startswith(("/", "\\")):
        raise BadRequestError("package_path must be relative to AGENT_UPDATE_DIR.")
    if body.activate:
        for row in db.scalars(select(AgentUpdateManifest).where(AgentUpdateManifest.active.is_(True))).all():
            row.active = False
    row = AgentUpdateManifest(version=str(body.manifest["version"]), manifest=body.manifest, package_path=body.package_path, active=body.activate)
    db.add(row)
    db.flush()
    _audit(db, user, request, "agent_update.published", "agent_update", str(row.id), {"version": row.version, "rollout": body.manifest.get("rollout_percent")})
    db.commit()
    return {"id": str(row.id), "version": row.version, "active": row.active}
