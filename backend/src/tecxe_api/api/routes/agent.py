"""Agent-facing routes: enrollment, heartbeat, event ingestion (Phases 09-10).

Authorization is bound to the device credential; the endpoint ID in the
Authorization header is the only identity source. A body-supplied endpoint
ID is never trusted.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Request
from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.orm import Session

from tecxe_api.api.deps import client_ip, get_agent_endpoint, get_db
from tecxe_api.core.config import Settings
from tecxe_api.core.errors import BadRequestError, RateLimitedError, UnauthorizedError
from tecxe_api.core.logging import get_logger
from tecxe_api.core.security import generate_agent_secret, hash_secret
from tecxe_api.db.base import as_utc, utcnow
from tecxe_api.models import AgentCredential, Endpoint, EndpointHealth, EnrollmentToken, Event
from tecxe_api.schemas.agent import (
    EnrollRequest,
    EnrollResponse,
    EventBatchRequest,
    EventBatchResponse,
    EventIn,
    EventResultItem,
    HeartbeatRequest,
    HeartbeatResponse,
)
from tecxe_api.services.audit import record_audit

router = APIRouter(prefix="/agent", tags=["agent"])
logger = get_logger(__name__)


@router.post("/enroll", response_model=EnrollResponse, status_code=201)
def enroll(
    payload: EnrollRequest,
    request: Request,
    db: Session = Depends(get_db),
) -> EnrollResponse:
    settings: Settings = request.app.state.settings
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
    return HeartbeatResponse(server_time=now)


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
    settings: Settings = request.app.state.settings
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
            }
            for event in to_insert
        ]
        inserted_count = _insert_ignore_conflicts(db, rows)
        endpoint.last_seen_at = now
        endpoint.ip_address = client_ip(request) or endpoint.ip_address
        db.commit()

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
