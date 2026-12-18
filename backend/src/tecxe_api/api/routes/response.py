"""Response engine and approval/policy routes (Phases 24-25)."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from tecxe_api.api.deps import client_ip, get_db, require_permission
from tecxe_api.core.errors import BadRequestError, NotFoundError
from tecxe_api.db.base import utcnow
from tecxe_api.models import ApprovalDecision, ResponseAction, ResponsePolicy, User
from tecxe_api.schemas.operations import (
    ApprovalDecisionOut,
    ResponseActionCreate,
    ResponseActionDecision,
    ResponseActionOut,
    ResponseActionTypeOut,
    ResponsePolicyOut,
    ResponsePolicyUpdate,
)
from tecxe_api.services.audit import record_audit
from tecxe_api.services.response import (
    ACTION_SPECS,
    ACTION_TYPES,
    EXECUTABLE_ACTION_TYPES,
    decide_action,
    ensure_default_policies,
    expire_stale_actions,
    request_action,
)

router = APIRouter(tags=["response"])


def _action_out(db: Session, action: ResponseAction) -> ResponseActionOut:
    policy = db.scalar(select(ResponsePolicy).where(ResponsePolicy.action_type == action.action_type))
    approval = db.scalar(
        select(ApprovalDecision).where(ApprovalDecision.response_action_id == action.id)
    )
    return ResponseActionOut(
        id=action.id,
        incident_id=action.incident_id,
        endpoint_id=action.endpoint_id,
        action_type=action.action_type,
        response_level=action.response_level,
        parameters=action.parameters,
        status=action.status,
        requested_by_id=action.requested_by_id,
        approved_by_id=action.approved_by_id,
        approval_expires_at=action.approval_expires_at,
        execution_expires_at=action.execution_expires_at,
        decided_at=action.decided_at,
        result=action.result,
        failure_reason=action.failure_reason,
        created_at=action.created_at,
        updated_at=action.updated_at,
        policy_name=policy.name if policy else None,
        approval=ApprovalDecisionOut.model_validate(approval) if approval else None,
    )


@router.get("/response/action-types", response_model=list[ResponseActionTypeOut])
def list_action_types(
    request: Request,
    _: User = Depends(require_permission("response:read")),
    db: Session = Depends(get_db),
) -> list[ResponseActionTypeOut]:
    ensure_default_policies(db, request.app.state.settings)
    policies = {
        p.action_type: p for p in db.scalars(select(ResponsePolicy)).all()
    }
    out: list[ResponseActionTypeOut] = []
    for spec in ACTION_TYPES:
        policy = policies.get(spec.action_type)
        mode = (
            "automatic"
            if spec.response_level == 1
            else "approval_required"
            if spec.response_level == 2
            else "manual_only"
        )
        out.append(
            ResponseActionTypeOut(
                action_type=spec.action_type,
                name=spec.name,
                response_level=spec.response_level,
                description=spec.description,
                execution_mode=mode,
                execution_supported=spec.action_type in EXECUTABLE_ACTION_TYPES,
            )
        )
    return out


@router.get("/response/policies", response_model=list[ResponsePolicyOut])
def list_policies(
    request: Request,
    _: User = Depends(require_permission("policies:read")),
    db: Session = Depends(get_db),
) -> list[ResponsePolicyOut]:
    ensure_default_policies(db, request.app.state.settings)
    policies = db.scalars(select(ResponsePolicy).order_by(ResponsePolicy.response_level, ResponsePolicy.action_type)).all()
    return [ResponsePolicyOut.model_validate(p) for p in policies]


@router.patch("/response/policies/{action_type}", response_model=ResponsePolicyOut)
def update_policy(
    action_type: str,
    payload: ResponsePolicyUpdate,
    request: Request,
    actor: User = Depends(require_permission("policies:write")),
    db: Session = Depends(get_db),
) -> ResponsePolicyOut:
    ensure_default_policies(db, request.app.state.settings)
    if action_type not in ACTION_SPECS:
        raise NotFoundError("Response policy was not found.")
    policy = db.scalar(select(ResponsePolicy).where(ResponsePolicy.action_type == action_type))
    if policy is None:
        raise NotFoundError("Response policy was not found.")
    changes: dict[str, object] = {}
    if payload.enabled is not None and payload.enabled != policy.enabled:
        policy.enabled = payload.enabled
        changes["enabled"] = payload.enabled
    if payload.approval_ttl_seconds is not None:
        # Level 3 actions have no approval window; TTL only applies to level 2.
        if policy.response_level != 2:
            raise BadRequestError("Approval TTL can only be configured for level 2 actions.")
        policy.approval_ttl_seconds = payload.approval_ttl_seconds
        changes["approval_ttl_seconds"] = payload.approval_ttl_seconds
    if changes:
        policy.updated_by_id = actor.id
        policy.updated_at = utcnow()
        record_audit(
            db,
            actor_type="user",
            actor_id=str(actor.id),
            action="response.policy_updated",
            target_type="response_policy",
            target_id=str(policy.id),
            ip_address=client_ip(request),
            details={"action_type": action_type, "changes": changes},
            user_id=actor.id,
        )
        db.commit()
        db.refresh(policy)
    return ResponsePolicyOut.model_validate(policy)


@router.get("/response/actions", response_model=list[ResponseActionOut])
def list_actions(
    request: Request,
    _: User = Depends(require_permission("response:read")),
    db: Session = Depends(get_db),
    limit: int = Query(default=100, ge=1, le=500),
    status: str | None = Query(default=None, max_length=32),
    incident_id: uuid.UUID | None = Query(default=None),
    endpoint_id: uuid.UUID | None = Query(default=None),
) -> list[ResponseActionOut]:
    ensure_default_policies(db, request.app.state.settings)
    statement = select(ResponseAction)
    if status:
        statement = statement.where(ResponseAction.status == status)
    if incident_id:
        statement = statement.where(ResponseAction.incident_id == incident_id)
    if endpoint_id:
        statement = statement.where(ResponseAction.endpoint_id == endpoint_id)
    rows = db.scalars(
        statement.order_by(ResponseAction.created_at.desc()).limit(limit)
    ).all()
    expire_stale_actions(db, rows)
    return [_action_out(db, action) for action in rows]


@router.get("/response/actions/{action_id}", response_model=ResponseActionOut)
def get_action(
    action_id: uuid.UUID,
    _: User = Depends(require_permission("response:read")),
    db: Session = Depends(get_db),
) -> ResponseActionOut:
    action = db.get(ResponseAction, action_id)
    if action is None:
        raise NotFoundError("Response action was not found.")
    expire_stale_actions(db, action)
    db.refresh(action)
    return _action_out(db, action)


@router.post("/response/actions", response_model=ResponseActionOut, status_code=201)
def create_action(
    payload: ResponseActionCreate,
    request: Request,
    actor: User = Depends(require_permission("response:write")),
    db: Session = Depends(get_db),
) -> ResponseActionOut:
    action = request_action(
        db,
        request.app.state.settings,
        actor,
        endpoint_id=payload.endpoint_id,
        action_type=payload.action_type,
        parameters=payload.parameters,
        incident_id=payload.incident_id,
        justification=payload.justification,
        ip_address=client_ip(request),
    )
    return _action_out(db, action)


@router.post("/response/actions/{action_id}/decision", response_model=ResponseActionOut)
def decide(
    action_id: uuid.UUID,
    payload: ResponseActionDecision,
    request: Request,
    actor: User = Depends(require_permission("response:approve")),
    db: Session = Depends(get_db),
) -> ResponseActionOut:
    action = db.get(ResponseAction, action_id)
    if action is None:
        raise NotFoundError("Response action was not found.")
    updated = decide_action(
        db,
        actor,
        action,
        decision=payload.decision,
        reason=payload.reason.strip(),
        ip_address=client_ip(request),
    )
    return _action_out(db, updated)
