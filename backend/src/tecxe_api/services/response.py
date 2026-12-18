"""Response engine foundation and approval / policy management (Phases 24-25).

Safe boundaries enforced here:
- Only registered action types are accepted; arbitrary commands are rejected.
- Level 1 (low-risk, reversible) actions are auto-approved by policy and recorded.
- Level 2 actions always require explicit administrator approval with expiry.
- Level 3 actions are manual-only and can never be approved or executed through the API.
- Endpoint execution is limited to the separate agent executor's fixed allowlist;
  this service only validates and authorizes requests, creates short-lived
  execution windows, and audits every state transition.
"""

from __future__ import annotations

import ipaddress
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from tecxe_api.core.config import Settings
from tecxe_api.core.errors import BadRequestError, ConflictError, ForbiddenError, NotFoundError
from tecxe_api.db.base import as_utc, utcnow
from tecxe_api.models import (
    ApprovalDecision,
    Endpoint,
    Incident,
    ResponseAction,
    ResponsePolicy,
    User,
)
from tecxe_api.services.audit import record_audit


@dataclass(frozen=True)
class ActionTypeSpec:
    action_type: str
    name: str
    response_level: int
    description: str
    required_parameters: tuple[str, ...] = ()
    parameter_types: tuple[tuple[str, type], ...] = ()


ACTION_TYPES: tuple[ActionTypeSpec, ...] = (
    # Level 1 — automatic, low-risk, reversible / non-disruptive
    ActionTypeSpec("collect_diagnostics", "Collect diagnostic information", 1, "Request additional non-destructive diagnostic data from the endpoint."),
    ActionTypeSpec("increase_monitoring", "Increase monitoring", 1, "Raise telemetry collection frequency around the affected endpoint or process."),
    ActionTypeSpec("generate_summary", "Generate investigation summary", 1, "Generate an evidence-based summary for the incident."),
    ActionTypeSpec("record_activity", "Record suspicious activity", 1, "Record an analyst-directed note about suspicious activity in the incident timeline."),
    # Level 2 — administrator approval required
    ActionTypeSpec("terminate_process", "Terminate process", 2, "Terminate a suspicious process only when PID, process name, and creation time still match the approved target.", required_parameters=("pid", "process_name", "process_create_time"), parameter_types=(("pid", int), ("process_name", str), ("process_create_time", float))),
    ActionTypeSpec("quarantine_file", "Quarantine file", 2, "Move a bounded, hash-verified user file into the agent quarantine directory.", required_parameters=("path", "sha256"), parameter_types=(("path", str), ("sha256", str))),
    ActionTypeSpec("disable_user_account", "Disable user account", 2, "Disable a local user account on the endpoint.", required_parameters=("username",), parameter_types=(("username", str),)),
    ActionTypeSpec("block_network_connection", "Block network connection", 2, "Block a network connection or remote address.", required_parameters=("remote_ip",), parameter_types=(("remote_ip", str),)),
    ActionTypeSpec("disable_scheduled_task", "Disable scheduled task", 2, "Disable a scheduled task on the endpoint.", required_parameters=("task_name",), parameter_types=(("task_name", str),)),
    ActionTypeSpec("disable_service", "Disable service", 2, "Disable a Windows service on the endpoint.", required_parameters=("service_name",), parameter_types=(("service_name", str),)),
    # Phases 65/66 - containment and expanded response actions (same L2 constraints)
    ActionTypeSpec("isolate_host", "Isolate host (network containment)", 2, "Apply endpoint firewall rules blocking all traffic except management access to the backend; reversible."),
    ActionTypeSpec("restore_network", "Restore network connectivity", 2, "Remove the containment firewall rules applied by isolate_host and verify management connectivity is intact."),
    ActionTypeSpec("kill_process_tree", "Kill process tree", 2, "Terminate an allowlisted non-protected process and its descendants after re-verifying process identity.", required_parameters=("pid", "process_name", "process_create_time"), parameter_types=(("pid", int), ("process_name", str), ("process_create_time", float))),
    ActionTypeSpec("delete_persistence_entry", "Delete persistence entry", 2, "Remove a single allowlisted persistence entry (scheduled task, service, run key or cron entry) and verify removal.", required_parameters=("kind", "name", "location"), parameter_types=(("kind", str), ("name", str), ("location", str))),
    ActionTypeSpec("block_file_hash", "Block file hash", 2, "Add a SHA-256 hash to the endpoint local enforcement blocklist so future executions are blocked.", required_parameters=("sha256",), parameter_types=(("sha256", str),)),
    ActionTypeSpec("restore_quarantined_file", "Restore quarantined file", 2, "Restore a file previously quarantined by this agent to an allowlisted location after hash verification.", required_parameters=("quarantine_id", "destination", "sha256"), parameter_types=(("quarantine_id", str), ("destination", str), ("sha256", str))),
    # Level 3 - manual administrator control only
    ActionTypeSpec("delete_system_file", "Delete system file", 3, "Delete a system file (manual administrator operation only).", required_parameters=("path",), parameter_types=(("path", str),)),
    ActionTypeSpec("major_configuration_change", "Major configuration change", 3, "Apply a major system configuration change (manual only)."),
    ActionTypeSpec("rebuild_system", "Rebuild compromised system", 3, "Rebuild/reimage a compromised endpoint (manual only)."),
    ActionTypeSpec("restore_component", "Restore critical component", 3, "Restore a critical system component (manual only)."),
    ActionTypeSpec("irreversible_remediation", "Irreversible remediation", 3, "Perform irreversible remediation (manual only)."),
)
ACTION_SPECS: dict[str, ActionTypeSpec] = {spec.action_type: spec for spec in ACTION_TYPES}
EXECUTABLE_ACTION_TYPES = frozenset(
    {
        "terminate_process",
        "quarantine_file",
        "isolate_host",
        "restore_network",
        "kill_process_tree",
        "delete_persistence_entry",
        "block_file_hash",
        "restore_quarantined_file",
    }
)
ACTION_DISPATCH_LEASE_SECONDS = 90
MAX_EXECUTION_ATTEMPTS = 3


def ensure_default_policies(db: Session, settings: Settings) -> None:
    existing = set(db.scalars(select(ResponsePolicy.action_type)).all())
    created = False
    for spec in ACTION_TYPES:
        if spec.action_type in existing:
            continue
        db.add(
            ResponsePolicy(
                action_type=spec.action_type,
                name=spec.name,
                response_level=spec.response_level,
                enabled=True,
                approval_ttl_seconds=settings.response_approval_ttl_seconds,
                description=spec.description,
            )
        )
        created = True
    if created:
        db.commit()


def _validate_parameters(spec: ActionTypeSpec, parameters: dict[str, Any]) -> None:
    allowed = set(spec.required_parameters)
    unknown = sorted(set(parameters) - allowed)
    if unknown:
        raise BadRequestError(
            "Action contains unsupported parameters.",
            details={"unsupported_parameters": unknown},
        )
    for name in spec.required_parameters:
        if name not in parameters or parameters[name] in (None, ""):
            raise BadRequestError(
                f"Action type '{spec.action_type}' requires parameter '{name}'.",
                details={"missing_parameter": name},
            )
    for name, expected in spec.parameter_types:
        if name in parameters:
            value = parameters[name]
            if expected is int and (not isinstance(value, int) or isinstance(value, bool) or value <= 0):
                raise BadRequestError(
                    f"Parameter '{name}' must be a positive integer.",
                    details={"parameter": name},
                )
            if expected is float and (
                isinstance(value, bool)
                or not isinstance(value, (int, float))
                or float(value) <= 0
            ):
                raise BadRequestError(
                    f"Parameter '{name}' must be a positive number.",
                    details={"parameter": name},
                )
            if expected is str and (not isinstance(value, str) or not value.strip() or len(value) > 1024):
                raise BadRequestError(
                    f"Parameter '{name}' must be a non-empty string (<=1024 chars).",
                    details={"parameter": name},
                )
            if expected is str and "\x00" in value:
                raise BadRequestError(
                    f"Parameter '{name}' contains an invalid character.",
                    details={"parameter": name},
                )
            if name == "remote_ip":
                try:
                    ipaddress.ip_address(value)
                except ValueError:
                    raise BadRequestError(
                        "Parameter 'remote_ip' must be a valid IPv4 or IPv6 address.",
                        details={"parameter": name},
                    ) from None
            if name == "sha256" and (
                len(value) != 64
                or any(char not in "0123456789abcdefABCDEF" for char in value)
            ):
                raise BadRequestError(
                    "Parameter 'sha256' must be a 64-character hexadecimal digest.",
                    details={"parameter": name},
                )


def expire_stale_actions(db: Session, actions: list[ResponseAction] | ResponseAction | None) -> None:
    """Lazily expire pending approvals whose time window has passed."""
    if actions is None:
        return
    items = actions if isinstance(actions, list) else [actions]
    now = utcnow()
    changed = False
    for action in items:
        if (
            action.status == "pending_approval"
            and action.approval_expires_at is not None
            and as_utc(action.approval_expires_at) <= now
        ):
            action.status = "expired"
            action.decided_at = now
            action.failure_reason = "approval window expired"
            existing = db.scalar(
                select(ApprovalDecision).where(ApprovalDecision.response_action_id == action.id)
            )
            if existing is None:
                db.add(
                    ApprovalDecision(
                        response_action_id=action.id,
                        decision="expired",
                        decided_by_email="system",
                        reason="approval window expired before decision",
                        decided_at=now,
                        expires_at=action.approval_expires_at,
                    )
                )
            record_audit(
                db,
                actor_type="system",
                actor_id="policy_expiry",
                action="response.action_expired",
                target_type="response_action",
                target_id=str(action.id),
                details={"action_type": action.action_type},
            )
            changed = True
    if changed:
        db.commit()


def request_action(
    db: Session,
    settings: Settings,
    actor: User,
    *,
    endpoint_id: uuid.UUID,
    action_type: str,
    parameters: dict[str, Any],
    incident_id: uuid.UUID | None,
    justification: str,
    ip_address: str | None,
) -> ResponseAction:
    ensure_default_policies(db, settings)
    spec = ACTION_SPECS.get(action_type)
    if spec is None:
        raise BadRequestError(
            "Unknown response action type.",
            details={"allowed_action_types": sorted(ACTION_SPECS)},
        )
    policy = db.scalar(select(ResponsePolicy).where(ResponsePolicy.action_type == action_type))
    if policy is None or not policy.enabled:
        raise ForbiddenError(
            "This response action type is disabled by policy.",
            details={"action_type": action_type},
        )
    endpoint = db.get(Endpoint, endpoint_id)
    if endpoint is None:
        raise NotFoundError("Endpoint was not found.")
    if endpoint.status == "revoked":
        raise BadRequestError("Cannot request a response action on a revoked endpoint.")
    if incident_id is not None:
        incident = db.get(Incident, incident_id)
        if incident is None:
            raise NotFoundError("Incident was not found.")

    _validate_parameters(spec, parameters)
    now = utcnow()
    level = int(policy.response_level)

    if level == 1:
        status = "approved"
        approved_by_id: uuid.UUID | None = None
        decided_at: datetime | None = now
        expires_at: datetime | None = None
        execution_expires_at: datetime | None = now + timedelta(seconds=int(policy.approval_ttl_seconds))
        result: dict[str, Any] | None = {"note": "Level 1 automated record; endpoint dispatch depends on a supported executor."}
    elif level == 2:
        status = "pending_approval"
        approved_by_id = None
        decided_at = None
        ttl = int(policy.approval_ttl_seconds)
        expires_at = now + timedelta(seconds=ttl)
        execution_expires_at = None
        result = None
    else:
        status = "manual_required"
        approved_by_id = None
        decided_at = None
        expires_at = None
        execution_expires_at = None
        result = {
            "note": "Level 3 operations are never executed or approved through the API; "
            "they require direct manual administrator control outside this workflow."
        }

    action = ResponseAction(
        incident_id=incident_id,
        endpoint_id=endpoint.id,
        action_type=action_type,
        response_level=level,
        parameters=parameters,
        status=status,
        requested_by_id=actor.id,
        approved_by_id=approved_by_id,
        approval_expires_at=expires_at,
        execution_expires_at=execution_expires_at,
        decided_at=decided_at,
        result=result,
        created_at=now,
        updated_at=now,
        tenant_id=endpoint.tenant_id or "default",
    )
    db.add(action)
    db.flush()
    record_audit(
        db,
        actor_type="user",
        actor_id=str(actor.id),
        action="response.action_requested",
        target_type="response_action",
        target_id=str(action.id),
        ip_address=ip_address,
        details={
            "action_type": action.action_type,
            "response_level": action.response_level,
            "status": action.status,
            "endpoint_id": str(endpoint.id),
            "incident_id": str(incident_id) if incident_id else None,
            "justification": justification,
        },
        user_id=actor.id,
        tenant_id=action.tenant_id,
    )
    db.commit()
    db.refresh(action)
    return action


def decide_action(
    db: Session,
    actor: User,
    action: ResponseAction,
    *,
    decision: str,
    reason: str,
    ip_address: str | None,
) -> ResponseAction:
    # Serialize decisions for this action. On PostgreSQL the row lock prevents two
    # concurrent administrators from both passing the pending-state check.
    locked_action = db.scalar(
        select(ResponseAction)
        .where(ResponseAction.id == action.id)
        .with_for_update()
    )
    if locked_action is None:
        raise NotFoundError("Response action was not found.")
    action = locked_action
    expire_stale_actions(db, action)
    db.refresh(action)
    if action.response_level == 3:
        raise ForbiddenError(
            "Level 3 actions are manual-only and cannot be approved through the API.",
            details={"response_level": 3},
        )
    if action.response_level != 2:
        raise BadRequestError("Only level 2 actions require administrator approval.")
    if action.status != "pending_approval":
        raise ConflictError(
            "Action is no longer pending approval.",
            details={"status": action.status},
        )
    if action.approval_expires_at is not None and as_utc(action.approval_expires_at) <= utcnow():
        raise ConflictError("Approval window has expired.", details={"status": "expired"})
    existing = db.scalar(
        select(ApprovalDecision).where(ApprovalDecision.response_action_id == action.id)
    )
    if existing is not None:
        raise ConflictError("An approval decision has already been recorded.")

    now = utcnow()
    approved = decision == "approve"
    action.status = "approved" if approved else "rejected"
    action.approved_by_id = actor.id if approved else None
    action.decided_at = now
    action.failure_reason = None if approved else (reason or "rejected by administrator")
    if approved:
        action.result = {"note": "Approved and awaiting endpoint execution."}
        policy = db.scalar(
            select(ResponsePolicy).where(ResponsePolicy.action_type == action.action_type)
        )
        ttl = int(policy.approval_ttl_seconds) if policy is not None else 1800
        action.execution_expires_at = now + timedelta(seconds=ttl)
    db.add(
        ApprovalDecision(
            response_action_id=action.id,
            decision="approved" if approved else "rejected",
            decided_by_id=actor.id,
            decided_by_email=actor.email,
            reason=reason,
            decided_at=now,
            expires_at=action.approval_expires_at,
        )
    )
    record_audit(
        db,
        actor_type="user",
        actor_id=str(actor.id),
        action="response.action_approved" if approved else "response.action_rejected",
        target_type="response_action",
        target_id=str(action.id),
        ip_address=ip_address,
        details={
            "action_type": action.action_type,
            "response_level": action.response_level,
            "reason": reason,
        },
        user_id=actor.id,
    )
    db.commit()
    db.refresh(action)
    return action
