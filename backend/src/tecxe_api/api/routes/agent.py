"""Agent-facing routes: enrollment, heartbeat, event ingestion (Phases 09-10).

Authorization is bound to the device credential; the endpoint ID in the
Authorization header is the only identity source. A body-supplied endpoint
ID is never trusted.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, Query, Request
from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.orm import Session

from tecxe_api.api.deps import client_ip, get_agent_endpoint, get_db
from tecxe_api.core.errors import (
    BadRequestError,
    ConflictError,
    RateLimitedError,
    UnauthorizedError,
)
from tecxe_api.core.logging import get_logger
from tecxe_api.core.security import generate_agent_secret, hash_secret
from tecxe_api.db.base import as_utc, utcnow
from tecxe_api.models import (
    AgentCredential,
    Endpoint,
    EndpointHealth,
    EnrollmentToken,
    Event,
    ResponseAction,
    ResponsePolicy,
)
from tecxe_api.schemas.agent import (
    AgentResponseActionOut,
    AgentResponseActionsOut,
    AgentResponseResultIn,
    EnrollRequest,
    EnrollResponse,
    EventBatchRequest,
    EventBatchResponse,
    EventIn,
    EventResultItem,
    HeartbeatRequest,
    HeartbeatResponse,
)
from tecxe_api.services import agent_ops
from tecxe_api.services.audit import record_audit
from tecxe_api.services.detection_engine import process_ingested_events
from tecxe_api.services.response import (
    ACTION_DISPATCH_LEASE_SECONDS,
    EXECUTABLE_ACTION_TYPES,
    MAX_EXECUTION_ATTEMPTS,
)

router = APIRouter(prefix="/agent", tags=["agent"])
logger = get_logger(__name__)


@router.post("/enroll", response_model=EnrollResponse, status_code=201)
def enroll(
    payload: EnrollRequest,
    request: Request,
    db: Session = Depends(get_db),
) -> EnrollResponse:
    ip = client_ip(request)
    limiter = request.app.state.enroll_limiter
    if not limiter.allow(ip or "unknown"):
        raise RateLimitedError("Too many enrollment attempts. Try again later.")

    token_hash = hash_secret(payload.token)
    record = db.scalar(
        select(EnrollmentToken)
        .where(EnrollmentToken.token_hash == token_hash)
        .with_for_update()
    )
    now = datetime.now(timezone.utc)
    if (
        record is None
        or record.used_at is not None
        or record.revoked_at is not None
        or as_utc(record.expires_at) <= now
    ):
        logger.info("agent enrollment rejected", extra={"event": "agent_enroll_rejected"})
        # Uniform error: do not reveal which token property failed.
        raise UnauthorizedError(
            "Enrollment token is invalid, expired, or already used.",
            details={"reason": "invalid_enrollment_token"},
        )

    endpoint = Endpoint(
        hostname=payload.hostname.strip(),
        device_id=payload.device_id.strip(),
        os_name=payload.os_name.strip(),
        os_version=payload.os_version.strip(),
        architecture=payload.architecture.strip(),
        agent_version=payload.agent_version.strip(),
        ip_address=ip,
        status="active",
    )
    db.add(endpoint)
    db.flush()

    secret = generate_agent_secret()
    credential = AgentCredential(endpoint_id=endpoint.id, secret_hash=hash_secret(secret))
    db.add(credential)

    record.used_at = now
    record.used_by_endpoint_id = endpoint.id

    record_audit(
        db,
        actor_type="agent",
        actor_id=str(endpoint.id),
        action="endpoint.enrolled",
        target_type="endpoint",
        target_id=str(endpoint.id),
        ip_address=ip,
        details={"hostname": endpoint.hostname, "token_id": str(record.id)},
    )
    db.commit()

    # Credential plaintext is returned exactly once; only its hash is stored.
    return EnrollResponse(
        endpoint_id=endpoint.id,
        credential=secret,
        server_time=now,
    )


@router.post("/heartbeat", response_model=HeartbeatResponse)
def heartbeat(
    payload: HeartbeatRequest,
    request: Request,
    endpoint: Endpoint = Depends(get_agent_endpoint),
    db: Session = Depends(get_db),
) -> HeartbeatResponse:
    now = utcnow()
    endpoint.last_seen_at = now
    endpoint.ip_address = client_ip(request) or endpoint.ip_address
    if payload.agent_version:
        endpoint.agent_version = payload.agent_version

    db.add(
        EndpointHealth(
            endpoint_id=endpoint.id,
            recorded_at=now,
            agent_version=payload.agent_version or endpoint.agent_version,
            uptime_seconds=payload.uptime_seconds,
            cpu_percent=payload.cpu_percent,
            memory_percent=payload.memory_percent,
            disk_percent=payload.disk_percent,
            queue_pending=payload.queue_pending,
            queue_dropped=payload.queue_dropped,
            collectors=payload.collectors,
            integrity=payload.integrity,
            resources=payload.resources,
        )
    )

    credential = db.scalar(
        select(AgentCredential).where(
            AgentCredential.endpoint_id == endpoint.id,
            AgentCredential.revoked_at.is_(None),
        )
    )
    if credential is not None:
        credential.last_used_at = now

    db.commit()
    agent_ops.check_integrity(db, endpoint, payload.integrity)
    return HeartbeatResponse(server_time=now, policy_version=agent_ops.get_policy(db).version)


@router.get("/actions", response_model=AgentResponseActionsOut)
def lease_response_actions(
    endpoint: Endpoint = Depends(get_agent_endpoint),
    db: Session = Depends(get_db),
    limit: int = Query(default=10, ge=1, le=25),
) -> AgentResponseActionsOut:
    """Lease only approved, unexpired, allowlisted actions to the authenticated endpoint."""
    now = utcnow()
    expired = db.scalars(
        select(ResponseAction)
        .where(
            ResponseAction.endpoint_id == endpoint.id,
            ResponseAction.status.in_(("approved", "dispatched")),
            ResponseAction.execution_expires_at.is_not(None),
            ResponseAction.execution_expires_at <= now,
        )
        .with_for_update(skip_locked=True)
    ).all()
    for action in expired:
        action.status = "expired"
        action.failure_reason = "execution authorization expired"
        action.dispatch_expires_at = None
        action.updated_at = now
        record_audit(
            db,
            actor_type="system",
            actor_id="response_execution_expiry",
            action="response.action_expired",
            target_type="response_action",
            target_id=str(action.id),
            details={"action_type": action.action_type},
        )
    exhausted = db.scalars(
        select(ResponseAction)
        .where(
            ResponseAction.endpoint_id == endpoint.id,
            ResponseAction.status == "dispatched",
            ResponseAction.dispatch_expires_at <= now,
            ResponseAction.execution_attempts >= MAX_EXECUTION_ATTEMPTS,
        )
        .with_for_update(skip_locked=True)
    ).all()
    for action in exhausted:
        action.status = "failed"
        action.failure_reason = "endpoint did not return a result before the retry limit"
        action.dispatch_expires_at = None
        action.updated_at = now
        record_audit(
            db,
            actor_type="system",
            actor_id="response_lease_expiry",
            action="response.action_failed",
            target_type="response_action",
            target_id=str(action.id),
            details={"action_type": action.action_type, "reason": "retry_limit"},
        )
    statement = (
        select(ResponseAction)
        .join(ResponsePolicy, ResponsePolicy.action_type == ResponseAction.action_type)
        .where(
            ResponseAction.endpoint_id == endpoint.id,
            ResponseAction.action_type.in_(EXECUTABLE_ACTION_TYPES),
            ResponseAction.response_level == 2,
            ResponseAction.approved_by_id.is_not(None),
            ResponsePolicy.enabled.is_(True),
            ResponsePolicy.response_level == ResponseAction.response_level,
            ResponseAction.execution_expires_at > now,
            (
                (ResponseAction.status == "approved")
                | (
                    (ResponseAction.status == "dispatched")
                    & (ResponseAction.dispatch_expires_at <= now)
                    & (ResponseAction.execution_attempts < MAX_EXECUTION_ATTEMPTS)
                )
            ),
        )
        .order_by(ResponseAction.created_at.asc())
        .limit(limit)
        .with_for_update(skip_locked=True)
    )
    actions = db.scalars(statement).all()
    leased: list[AgentResponseActionOut] = []
    for action in actions:
        lease_until = min(
            now + timedelta(seconds=ACTION_DISPATCH_LEASE_SECONDS),
            action.execution_expires_at,
        )
        action.status = "dispatched"
        action.dispatch_expires_at = lease_until
        action.execution_attempts += 1
        action.updated_at = now
        leased.append(
            AgentResponseActionOut(
                id=action.id,
                action_type=action.action_type,
                parameters=action.parameters,
                execution_expires_at=action.execution_expires_at,
                dispatch_expires_at=lease_until,
            )
        )
        record_audit(
            db,
            actor_type="agent",
            actor_id=str(endpoint.id),
            action="response.action_dispatched",
            target_type="response_action",
            target_id=str(action.id),
            details={"action_type": action.action_type, "attempt": action.execution_attempts},
        )
    db.commit()
    return AgentResponseActionsOut(actions=leased, server_time=now)


@router.post("/actions/{action_id}/result")
def record_response_result(
    action_id: uuid.UUID,
    payload: AgentResponseResultIn,
    endpoint: Endpoint = Depends(get_agent_endpoint),
    db: Session = Depends(get_db),
) -> dict:
    """Persist a bounded endpoint result once; duplicate result IDs are idempotent."""
    action = db.scalar(
        select(ResponseAction)
        .where(ResponseAction.id == action_id)
        .with_for_update()
    )
    if action is None or action.endpoint_id != endpoint.id:
        raise UnauthorizedError("Response action is not assigned to this endpoint.")
    terminal = {"succeeded", "failed", "verification_failed", "expired", "cancelled"}
    if action.status in terminal:
        if action.execution_result_id == payload.result_id:
            return {"id": str(action.id), "status": action.status, "result": action.result}
        raise ConflictError("Response action already has a final result.")
    if action.status != "dispatched":
        raise ConflictError("Response action is not currently leased to this endpoint.")

    allowed_result_keys = {
        "verified", "method", "target", "sha256", "pid", "reason", "quarantine_id",
        "previous_state", "restored", "removed_entries", "blocked_hash", "restored_path",
        "pids", "process_count", "isolation_state",
    }
    safe_result: dict[str, object] = {}
    for key, value in payload.result.items():
        if key not in allowed_result_keys:
            continue
        if isinstance(value, (str, int, float, bool)) or value is None:
            safe_result[key] = value if not isinstance(value, str) else value[:512]
    now = utcnow()
    action.execution_result_id = payload.result_id
    final_status = payload.status
    if final_status == "succeeded" and safe_result.get("verified") is not True:
        final_status = "verification_failed"
    action.status = final_status
    action.result = safe_result
    action.failure_reason = str(safe_result.get("reason") or "")[:512] or None
    action.dispatch_expires_at = None
    action.updated_at = now
    record_audit(
        db,
        actor_type="agent",
        actor_id=str(endpoint.id),
        action=f"response.action_{final_status}",
        target_type="response_action",
        target_id=str(action.id),
        details={"action_type": action.action_type, "result_id": str(payload.result_id), "result": safe_result},
    )
    db.commit()
    return {"id": str(action.id), "status": action.status, "result": action.result}


def _insert_ignore_conflicts(db: Session, rows: list[dict]) -> int:
    """Insert event rows, silently skipping rows violating (endpoint_id, event_id)."""
    dialect = db.get_bind().dialect.name
    if dialect == "postgresql":
        statement = pg_insert(Event).values(rows).on_conflict_do_nothing(
            index_elements=["endpoint_id", "event_id"]
        )
    elif dialect == "sqlite":
        statement = sqlite_insert(Event).values(rows).on_conflict_do_nothing(
            index_elements=["endpoint_id", "event_id"]
        )
    else:  # pragma: no cover - no other database is supported
        raise BadRequestError("Unsupported database dialect.")
    result = db.execute(statement)
    return int(result.rowcount or 0)


@router.post("/events", response_model=EventBatchResponse)
def ingest_events(
    payload: EventBatchRequest,
    request: Request,
    endpoint: Endpoint = Depends(get_agent_endpoint),
    db: Session = Depends(get_db),
) -> EventBatchResponse:
    limiter = request.app.state.agent_event_limiter
    if not limiter.allow(str(endpoint.id)):
        raise RateLimitedError("Event ingestion rate limit exceeded.")

    results: list[EventResultItem] = []
    valid: list[EventIn] = []

    for raw in payload.events:
        raw_id = str(raw.get("event_id")) if isinstance(raw, dict) else ""
        try:
            event = EventIn.model_validate(raw)
        except ValidationError as exc:
            first = exc.errors()[0] if exc.errors() else {"msg": "Invalid event"}
            field = ".".join(str(p) for p in first.get("loc", ()) if p != "payload")
            reason = f"{field}: {first.get('msg', 'invalid event')}" if field else str(first.get("msg"))
            results.append(
                EventResultItem(
                    event_id=raw_id[:64] or "unknown",
                    status="rejected",
                    reason=reason[:200],
                )
            )
            continue
        valid.append(event)

    now = utcnow()
    # Deduplicate inside the batch as well as against stored rows; first occurrence wins.
    seen_in_batch: set[str] = set()
    unique_valid: list[EventIn] = []
    for event in valid:
        if event.event_id in seen_in_batch:
            results.append(
                EventResultItem(
                    event_id=event.event_id,
                    status="duplicate",
                    reason="duplicate event_id in batch",
                )
            )
            continue
        seen_in_batch.add(event.event_id)
        unique_valid.append(event)

    existing_ids: set[str] = set()
    if unique_valid:
        existing_ids = set(
            db.scalars(
                select(Event.event_id).where(
                    Event.endpoint_id == endpoint.id,
                    Event.event_id.in_([event.event_id for event in unique_valid]),
                )
            ).all()
        )

    to_insert = [event for event in unique_valid if event.event_id not in existing_ids]
    inserted_count = 0
    if to_insert:
        rows = [
            {
                "id": uuid.uuid4(),
                "event_id": event.event_id,
                "endpoint_id": endpoint.id,
                "schema_version": event.schema_version,
                "source": event.source,
                "category": event.category,
                "event_type": event.event_type,
                "occurred_at": event.occurred_at,
                "received_at": now,
                "payload": event.payload,
                "tenant_id": getattr(endpoint, "tenant_id", None) or "default",
            }
            for event in to_insert
        ]
        inserted_count = _insert_ignore_conflicts(db, rows)
        endpoint.last_seen_at = now
        endpoint.ip_address = client_ip(request) or endpoint.ip_address
        db.commit()
        # Deterministic correlation + detection runs synchronously here so alerts appear
        # immediately; AI analysis stays opt-in and can never block ingestion.
        stored_events = db.scalars(
            select(Event).where(
                Event.endpoint_id == endpoint.id,
                Event.event_id.in_([event.event_id for event in to_insert]),
            )
        ).all()
        process_ingested_events(db, endpoint, list(stored_events))

    # Events that raced with another request count as duplicates.
    inserted_ids: set[str] = set()
    if to_insert and inserted_count < len(to_insert):
        present_ids = set(
            db.scalars(
                select(Event.event_id).where(
                    Event.endpoint_id == endpoint.id,
                    Event.event_id.in_([event.event_id for event in to_insert]),
                )
            ).all()
        )
        # We cannot tell which of the raced rows we inserted; classify rows absent from the
        # pre-check as accepted up to inserted_count and the rest duplicate.
        remainder = [e.event_id for e in to_insert if e.event_id in present_ids]
        inserted_ids = set(remainder[:inserted_count])
        for event_id in remainder[inserted_count:]:
            results.append(
                EventResultItem(
                    event_id=event_id, status="duplicate", reason="already ingested"
                )
            )
    else:
        inserted_ids = {event.event_id for event in to_insert}

    for event in unique_valid:
        if event.event_id in existing_ids:
            results.append(
                EventResultItem(event_id=event.event_id, status="duplicate", reason="already ingested")
            )
        elif event.event_id in inserted_ids:
            results.append(EventResultItem(event_id=event.event_id, status="accepted"))

    accepted = sum(1 for item in results if item.status == "accepted")
    duplicate = sum(1 for item in results if item.status == "duplicate")
    rejected = sum(1 for item in results if item.status == "rejected")
    return EventBatchResponse(
        results=results, accepted=accepted, duplicate=duplicate, rejected=rejected
    )


# --------------------------------------------------------------- Phases 37, 38, 44
@router.get("/policy")
def agent_policy(
    endpoint: Endpoint = Depends(get_agent_endpoint),
    db: Session = Depends(get_db),
) -> dict:
    return agent_ops.agent_policy_document(db, endpoint)


@router.get("/update")
def agent_update_manifest(
    endpoint: Endpoint = Depends(get_agent_endpoint),
    db: Session = Depends(get_db),
) -> dict:
    row = agent_ops.active_manifest(db)
    return {"manifest": row.manifest if row is not None else None}


@router.get("/update/package")
def agent_update_package(
    request: Request,
    endpoint: Endpoint = Depends(get_agent_endpoint),
    db: Session = Depends(get_db),
):
    from pathlib import Path

    from fastapi.responses import FileResponse

    from tecxe_api.core.errors import NotFoundError

    row = agent_ops.active_manifest(db)
    base = request.app.state.settings.agent_update_dir
    if row is None or not base or not row.package_path:
        raise NotFoundError("No agent update package is published.")
    root = Path(base).resolve()
    path = (root / row.package_path).resolve()
    if root not in path.parents or not path.is_file():
        raise NotFoundError("No agent update package is published.")
    return FileResponse(path, media_type="application/octet-stream", filename=path.name)


@router.post("/uninstall/verify")
def agent_uninstall_verify(
    body: dict,
    request: Request,
    endpoint: Endpoint = Depends(get_agent_endpoint),
    db: Session = Depends(get_db),
) -> dict:
    token = str(body.get("token") or "")[:200]
    allowed = bool(token) and agent_ops.consume_uninstall_token(db, endpoint, token)
    record_audit(
        db,
        actor_type="agent",
        actor_id=str(endpoint.id),
        action="agent.uninstall_verified" if allowed else "agent.uninstall_denied",
        target_type="endpoint",
        target_id=str(endpoint.id),
        ip_address=client_ip(request),
    )
    db.commit()
    return {"allowed": allowed}
