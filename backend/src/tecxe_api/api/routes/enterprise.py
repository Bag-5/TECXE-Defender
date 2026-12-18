"""Phases 75-80: tenants, policy profiles, compliance, dashboards, audit chain."""

from __future__ import annotations

import uuid
from pathlib import Path

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import FileResponse, Response
from sqlalchemy import select
from sqlalchemy.orm import Session

from tecxe_api.api.deps import client_ip, get_db, require_permission
from tecxe_api.core.errors import ConflictError, NotFoundError
from tecxe_api.db.base import utcnow
from tecxe_api.models import (
    AuditLog,
    ComplianceReport,
    DashboardReport,
    Endpoint,
    HostGroup,
    PolicyAssignment,
    PolicyProfile,
    PolicyProfileVersion,
    Tenant,
    User,
)
from tecxe_api.schemas.enterprise import (
    ComplianceReportCreate,
    DashboardReportCreate,
    HostGroupCreate,
    HostGroupUpdate,
    PolicyAssignmentCreate,
    PolicyProfileCreate,
    PolicyProfileStatusUpdate,
    PolicyProfileUpdate,
    TenantCreate,
    TenantUpdate,
)
from tecxe_api.services import compliance, dashboards, policy_profiles
from tecxe_api.services.audit import record_audit, verify_audit_chain
from tecxe_api.services.tenancy import scoped, tenant_of

router = APIRouter(tags=["enterprise"])


# --- Tenants ------------------------------------------------------------------


def _tenant_out(row: Tenant) -> dict:
    return {
        "id": row.id,
        "name": row.name,
        "active": row.active,
        "created_at": row.created_at.isoformat() if row.created_at else None,
    }


@router.get("/tenants")
def list_tenants(
    _: User = Depends(require_permission("tenants:read")),
    db: Session = Depends(get_db),
) -> list[dict]:
    rows = db.scalars(select(Tenant).order_by(Tenant.id.asc())).all()
    return [_tenant_out(r) for r in rows]


@router.post("/tenants", status_code=201)
def create_tenant(
    payload: TenantCreate,
    request: Request,
    actor: User = Depends(require_permission("tenants:write")),
    db: Session = Depends(get_db),
) -> dict:
    if db.get(Tenant, payload.id) is not None:
        raise ConflictError("A tenant with that id already exists.")
    row = Tenant(id=payload.id, name=payload.name.strip()[:200], active=True, created_at=utcnow())
    db.add(row)
    db.flush()
    record_audit(
        db,
        actor_type="user",
        actor_id=str(actor.id),
        action="tenant.created",
        target_type="tenant",
        target_id=row.id,
        ip_address=client_ip(request),
        details={"name": row.name},
        user_id=actor.id,
        tenant_id=row.id,
    )
    db.commit()
    db.refresh(row)
    return _tenant_out(row)


@router.patch("/tenants/{tenant_id}")
def update_tenant(
    tenant_id: str,
    payload: TenantUpdate,
    request: Request,
    actor: User = Depends(require_permission("tenants:write")),
    db: Session = Depends(get_db),
) -> dict:
    row = db.get(Tenant, tenant_id)
    if row is None:
        raise NotFoundError("Tenant was not found.")
    if payload.name is not None:
        row.name = payload.name.strip()[:200]
    if payload.active is not None:
        row.active = payload.active
    record_audit(
        db,
        actor_type="user",
        actor_id=str(actor.id),
        action="tenant.updated",
        target_type="tenant",
        target_id=row.id,
        ip_address=client_ip(request),
        details={"name": row.name, "active": row.active},
        user_id=actor.id,
        tenant_id=row.id,
    )
    db.commit()
    db.refresh(row)
    return _tenant_out(row)


# --- Host groups --------------------------------------------------------------


def _group_out(row: HostGroup) -> dict:
    return {
        "id": str(row.id),
        "tenant_id": row.tenant_id,
        "name": row.name,
        "description": row.description,
        "match_tags": row.match_tags,
        "match_os": row.match_os,
        "priority": row.priority,
        "created_at": row.created_at.isoformat() if row.created_at else None,
    }


@router.get("/host-groups")
def list_host_groups(
    actor: User = Depends(require_permission("groups:read")),
    db: Session = Depends(get_db),
) -> list[dict]:
    rows = db.scalars(
        scoped(select(HostGroup), HostGroup, tenant_of(actor)).order_by(HostGroup.priority.asc(), HostGroup.name.asc())
    ).all()
    return [_group_out(r) for r in rows]


@router.post("/host-groups", status_code=201)
def create_host_group(
    payload: HostGroupCreate,
    request: Request,
    actor: User = Depends(require_permission("groups:write")),
    db: Session = Depends(get_db),
) -> dict:
    row = policy_profiles.create_group(
        db,
        tenant_id=tenant_of(actor),
        actor=actor,
        name=payload.name,
        description=payload.description,
        match_tags=payload.match_tags,
        match_os=payload.match_os,
        priority=payload.priority,
        ip_address=client_ip(request),
    )
    return _group_out(row)


@router.patch("/host-groups/{group_id}")
def update_host_group(
    group_id: uuid.UUID,
    payload: HostGroupUpdate,
    request: Request,
    actor: User = Depends(require_permission("groups:write")),
    db: Session = Depends(get_db),
) -> dict:
    group = policy_profiles.group_for_tenant(db, group_id, tenant_of(actor))
    row = policy_profiles.update_group(
        db,
        group=group,
        actor=actor,
        name=payload.name,
        description=payload.description,
        match_tags=payload.match_tags,
        match_os=payload.match_os,
        priority=payload.priority,
        ip_address=client_ip(request),
    )
    return _group_out(row)


@router.delete("/host-groups/{group_id}")
def delete_host_group(
    group_id: uuid.UUID,
    request: Request,
    actor: User = Depends(require_permission("groups:write")),
    db: Session = Depends(get_db),
) -> dict:
    group = policy_profiles.group_for_tenant(db, group_id, tenant_of(actor))
    policy_profiles.delete_group(db, group=group, actor=actor, ip_address=client_ip(request))
    return {"deleted": True, "id": str(group_id)}


# --- Policy profiles ----------------------------------------------------------


def _profile_out(row: PolicyProfile, *, include_definition: bool = False) -> dict:
    out = {
        "id": str(row.id),
        "tenant_id": row.tenant_id,
        "name": row.name,
        "description": row.description,
        "status": row.status,
        "current_version": row.current_version,
        "created_by_id": str(row.created_by_id) if row.created_by_id else None,
        "created_at": row.created_at.isoformat() if row.created_at else None,
        "updated_at": row.updated_at.isoformat() if row.updated_at else None,
    }
    if include_definition:
        out["definition"] = row.definition
    return out


def _assignment_out(row: PolicyAssignment) -> dict:
    return {
        "id": str(row.id),
        "tenant_id": row.tenant_id,
        "profile_id": str(row.profile_id),
        "group_id": str(row.group_id) if row.group_id else None,
        "endpoint_id": str(row.endpoint_id) if row.endpoint_id else None,
        "priority": row.priority,
        "created_at": row.created_at.isoformat() if row.created_at else None,
    }


@router.get("/policy-profiles")
def list_policy_profiles(
    actor: User = Depends(require_permission("policy_profiles:read")),
    db: Session = Depends(get_db),
) -> list[dict]:
    rows = db.scalars(
        scoped(select(PolicyProfile), PolicyProfile, tenant_of(actor)).order_by(PolicyProfile.name.asc())
    ).all()
    return [_profile_out(r) for r in rows]


@router.post("/policy-profiles", status_code=201)
def create_policy_profile(
    payload: PolicyProfileCreate,
    request: Request,
    actor: User = Depends(require_permission("policy_profiles:write")),
    db: Session = Depends(get_db),
) -> dict:
    row = policy_profiles.create_profile(
        db,
        tenant_id=tenant_of(actor),
        actor=actor,
        name=payload.name,
        description=payload.description,
        definition=payload.definition,
        ip_address=client_ip(request),
    )
    return _profile_out(row, include_definition=True)


@router.get("/policy-profiles/{profile_id}")
def get_policy_profile(
    profile_id: uuid.UUID,
    actor: User = Depends(require_permission("policy_profiles:read")),
    db: Session = Depends(get_db),
) -> dict:
    row = policy_profiles.profile_for_tenant(db, profile_id, tenant_of(actor))
    out = _profile_out(row, include_definition=True)
    versions = db.scalars(
        select(PolicyProfileVersion)
        .where(PolicyProfileVersion.profile_id == row.id)
        .order_by(PolicyProfileVersion.version.desc())
    ).all()
    out["versions"] = [
        {
            "id": str(v.id),
            "version": v.version,
            "change_note": v.change_note,
            "definition": v.definition,
            "created_at": v.created_at.isoformat() if v.created_at else None,
        }
        for v in versions
    ]
    return out


@router.patch("/policy-profiles/{profile_id}")
def update_policy_profile(
    profile_id: uuid.UUID,
    payload: PolicyProfileUpdate,
    request: Request,
    actor: User = Depends(require_permission("policy_profiles:write")),
    db: Session = Depends(get_db),
) -> dict:
    row = policy_profiles.profile_for_tenant(db, profile_id, tenant_of(actor))
    updated = policy_profiles.update_profile(
        db,
        profile=row,
        actor=actor,
        description=payload.description,
        definition=payload.definition,
        change_note=payload.change_note,
        ip_address=client_ip(request),
    )
    return _profile_out(updated, include_definition=True)


@router.post("/policy-profiles/{profile_id}/status")
def set_policy_profile_status(
    profile_id: uuid.UUID,
    payload: PolicyProfileStatusUpdate,
    request: Request,
    actor: User = Depends(require_permission("policy_profiles:write")),
    db: Session = Depends(get_db),
) -> dict:
    row = policy_profiles.profile_for_tenant(db, profile_id, tenant_of(actor))
    updated = policy_profiles.set_profile_status(
        db, profile=row, actor=actor, status=payload.status, ip_address=client_ip(request)
    )
    return _profile_out(updated)


@router.get("/policy-assignments")
def list_policy_assignments(
    actor: User = Depends(require_permission("policy_profiles:read")),
    db: Session = Depends(get_db),
) -> list[dict]:
    rows = db.scalars(
        scoped(select(PolicyAssignment), PolicyAssignment, tenant_of(actor)).order_by(
            PolicyAssignment.priority.asc()
        )
    ).all()
    return [_assignment_out(r) for r in rows]


@router.post("/policy-assignments", status_code=201)
def create_policy_assignment(
    payload: PolicyAssignmentCreate,
    request: Request,
    actor: User = Depends(require_permission("policy_profiles:write")),
    db: Session = Depends(get_db),
) -> dict:
    row = policy_profiles.create_assignment(
        db,
        tenant_id=tenant_of(actor),
        actor=actor,
        profile_id=payload.profile_id,
        group_id=payload.group_id,
        endpoint_id=payload.endpoint_id,
        priority=payload.priority,
        ip_address=client_ip(request),
    )
    return _assignment_out(row)


@router.delete("/policy-assignments/{assignment_id}")
def delete_policy_assignment(
    assignment_id: uuid.UUID,
    request: Request,
    actor: User = Depends(require_permission("policy_profiles:write")),
    db: Session = Depends(get_db),
) -> dict:
    tenant_id = tenant_of(actor)
    row = db.get(PolicyAssignment, assignment_id)
    if row is None or row.tenant_id != tenant_id:
        raise NotFoundError("Policy assignment was not found.")
    policy_profiles.delete_assignment(db, assignment=row, actor=actor, ip_address=client_ip(request))
    return {"deleted": True, "id": str(assignment_id)}


@router.get("/endpoints/{endpoint_id}/effective-policy")
def endpoint_effective_policy(
    endpoint_id: uuid.UUID,
    actor: User = Depends(require_permission("policy_profiles:read")),
    db: Session = Depends(get_db),
) -> dict:
    endpoint = db.get(Endpoint, endpoint_id)
    if endpoint is None or (endpoint.tenant_id or "default") != tenant_of(actor):
        raise NotFoundError("Endpoint was not found.")
    return policy_profiles.resolve_for_endpoint(db, endpoint)


# --- Compliance ---------------------------------------------------------------


def _compliance_out(row: ComplianceReport, *, include_body: bool = False) -> dict:
    out = {
        "id": str(row.id),
        "tenant_id": row.tenant_id,
        "framework": row.framework,
        "title": row.title,
        "period_start": row.period_start.isoformat() if row.period_start else None,
        "period_end": row.period_end.isoformat() if row.period_end else None,
        "summary": row.summary,
        "generated_by_id": str(row.generated_by_id) if row.generated_by_id else None,
        "created_at": row.created_at.isoformat() if row.created_at else None,
    }
    if include_body:
        out["controls"] = row.controls
        out["markdown"] = row.markdown
    return out


@router.get("/compliance/frameworks")
def compliance_frameworks(
    _: User = Depends(require_permission("compliance:read")),
) -> list[dict]:
    return compliance.list_frameworks()


@router.get("/compliance/reports")
def list_compliance_reports(
    actor: User = Depends(require_permission("compliance:read")),
    db: Session = Depends(get_db),
    limit: int = Query(default=100, ge=1, le=500),
) -> list[dict]:
    rows = db.scalars(
        scoped(select(ComplianceReport), ComplianceReport, tenant_of(actor))
        .order_by(ComplianceReport.created_at.desc())
        .limit(limit)
    ).all()
    return [_compliance_out(r) for r in rows]


@router.post("/compliance/reports", status_code=201)
def generate_compliance_report(
    payload: ComplianceReportCreate,
    request: Request,
    actor: User = Depends(require_permission("compliance:write")),
    db: Session = Depends(get_db),
) -> dict:
    row = compliance.generate_report(
        db,
        tenant_id=tenant_of(actor),
        actor=actor,
        framework=payload.framework,
        period_start=payload.period_start,
        period_end=payload.period_end,
        ip_address=client_ip(request),
    )
    return _compliance_out(row, include_body=True)


def _compliance_for(db: Session, report_id: uuid.UUID, tenant_id: str) -> ComplianceReport:
    row = db.get(ComplianceReport, report_id)
    if row is None or row.tenant_id != tenant_id:
        raise NotFoundError("Compliance report was not found.")
    return row


@router.get("/compliance/reports/{report_id}")
def get_compliance_report(
    report_id: uuid.UUID,
    actor: User = Depends(require_permission("compliance:read")),
    db: Session = Depends(get_db),
) -> dict:
    return _compliance_out(_compliance_for(db, report_id, tenant_of(actor)), include_body=True)


@router.get("/compliance/reports/{report_id}/markdown")
def compliance_report_markdown(
    report_id: uuid.UUID,
    actor: User = Depends(require_permission("compliance:read")),
    db: Session = Depends(get_db),
) -> Response:
    row = _compliance_for(db, report_id, tenant_of(actor))
    return Response(
        content=row.markdown,
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="compliance-{row.framework}-{row.id}.md"'},
    )


# --- Dashboards ---------------------------------------------------------------


def _dashboard_out(row: DashboardReport) -> dict:
    return {
        "id": str(row.id),
        "tenant_id": row.tenant_id,
        "kind": row.kind,
        "period_days": row.period_days,
        "payload": row.payload,
        "sha256": row.sha256,
        "has_pdf": bool(row.pdf_path),
        "created_at": row.created_at.isoformat() if row.created_at else None,
    }


@router.get("/dashboards/soc")
def soc_dashboard(
    actor: User = Depends(require_permission("dashboards:read")),
    db: Session = Depends(get_db),
    period_days: int = Query(default=30, ge=1, le=365),
) -> dict:
    return dashboards.compute_soc_metrics(db, tenant_of(actor), period_days)


@router.get("/dashboards/executive")
def executive_dashboard(
    actor: User = Depends(require_permission("dashboards:read")),
    db: Session = Depends(get_db),
    period_days: int = Query(default=30, ge=1, le=365),
) -> dict:
    return dashboards.compute_executive_posture(db, tenant_of(actor), period_days)


@router.get("/dashboards/reports")
def list_dashboard_reports(
    actor: User = Depends(require_permission("dashboards:read")),
    db: Session = Depends(get_db),
    limit: int = Query(default=50, ge=1, le=200),
) -> list[dict]:
    rows = db.scalars(
        scoped(select(DashboardReport), DashboardReport, tenant_of(actor))
        .order_by(DashboardReport.created_at.desc())
        .limit(limit)
    ).all()
    return [_dashboard_out(r) for r in rows]


@router.post("/dashboards/reports", status_code=201)
def generate_dashboard_report(
    payload: DashboardReportCreate,
    request: Request,
    actor: User = Depends(require_permission("dashboards:write")),
    db: Session = Depends(get_db),
) -> dict:
    row = dashboards.generate_dashboard(
        db,
        request.app.state.settings,
        tenant_id=tenant_of(actor),
        kind=payload.kind,
        period_days=payload.period_days,
        actor=actor,
        ip_address=client_ip(request),
    )
    return _dashboard_out(row)


def _dashboard_for(db: Session, report_id: uuid.UUID, tenant_id: str) -> DashboardReport:
    row = db.get(DashboardReport, report_id)
    if row is None or row.tenant_id != tenant_id:
        raise NotFoundError("Dashboard report was not found.")
    return row


@router.get("/dashboards/reports/{report_id}")
def get_dashboard_report(
    report_id: uuid.UUID,
    actor: User = Depends(require_permission("dashboards:read")),
    db: Session = Depends(get_db),
) -> dict:
    return _dashboard_out(_dashboard_for(db, report_id, tenant_of(actor)))


@router.get("/dashboards/reports/{report_id}/pdf")
def dashboard_report_pdf(
    report_id: uuid.UUID,
    request: Request,
    actor: User = Depends(require_permission("dashboards:read")),
    db: Session = Depends(get_db),
) -> FileResponse:
    row = _dashboard_for(db, report_id, tenant_of(actor))
    settings = request.app.state.settings
    base = Path(settings.artifact_write_dir or settings.data_dir or "data").resolve()
    path = Path(row.pdf_path).resolve()
    if not path.is_file() or (base not in path.parents and path != base):
        raise NotFoundError("Dashboard report PDF was not found.")
    return FileResponse(path, media_type="application/pdf", filename=f"{row.kind}-{row.id}.pdf")


# --- Audit chain --------------------------------------------------------------


@router.get("/audit/verify")
def verify_audit(
    actor: User = Depends(require_permission("audit:verify")),
    db: Session = Depends(get_db),
) -> dict:
    return verify_audit_chain(db, tenant_of(actor))


@router.get("/audit/chain")
def audit_chain(
    actor: User = Depends(require_permission("audit:read")),
    db: Session = Depends(get_db),
    limit: int = Query(default=100, ge=1, le=500),
    after_id: uuid.UUID | None = Query(default=None),
) -> dict:
    tenant_id = tenant_of(actor)
    statement = (
        select(AuditLog)
        .where(AuditLog.tenant_id == tenant_id, AuditLog.entry_hash.is_not(None))
        .order_by(AuditLog.created_at.asc(), AuditLog.id.asc())
    )
    if after_id is not None:
        anchor = db.get(AuditLog, after_id)
        if anchor is None or anchor.tenant_id != tenant_id:
            raise NotFoundError("Audit entry was not found.")
        statement = statement.where(
            (AuditLog.created_at > anchor.created_at)
            | ((AuditLog.created_at == anchor.created_at) & (AuditLog.id > anchor.id))
        )
    rows = db.scalars(statement.limit(limit)).all()
    return {
        "tenant_id": tenant_id,
        "entries": [
            {
                "id": str(r.id),
                "actor_type": r.actor_type,
                "actor_id": r.actor_id,
                "action": r.action,
                "target_type": r.target_type,
                "target_id": r.target_id,
                "ip_address": r.ip_address,
                "details": r.details,
                "prev_hash": r.prev_hash,
                "entry_hash": r.entry_hash,
                "created_at": r.created_at.isoformat() if r.created_at else None,
            }
            for r in rows
        ],
        "next_after_id": str(rows[-1].id) if rows else None,
    }
