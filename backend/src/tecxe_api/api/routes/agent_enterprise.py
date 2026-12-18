"""Phases 61-63: agent-facing console command, forensics, isolation, and policy routes."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from tecxe_api.api.deps import get_agent_endpoint, get_db
from tecxe_api.core.errors import BadRequestError
from tecxe_api.models import ConsoleCommand, Endpoint, ForensicCollection
from tecxe_api.services import console as console_service
from tecxe_api.services import forensics, policy_profiles
from tecxe_api.services.audit import record_audit

router = APIRouter(prefix="/agent", tags=["agent-enterprise"])


class ConsoleCommandResultIn(BaseModel):
    result_id: str = Field(min_length=1, max_length=128)
    status: str = Field(pattern=r"^(succeeded|failed)$")
    output: str = Field(default="", max_length=65_536)
    error: str | None = Field(default=None, max_length=512)


class ForensicsCompleteRequest(BaseModel):
    status: str = Field(pattern=r"^(completed|failed)$")
    failure_reason: str | None = Field(default=None, max_length=1000)


@router.get("/console/commands")
def lease_console_commands(
    endpoint: Endpoint = Depends(get_agent_endpoint),
    db: Session = Depends(get_db),
) -> dict:
    rows = console_service.lease_commands(db, endpoint)
    return {
        "commands": [
            {
                "id": str(row.id),
                "command": row.command,
                "args": row.args,
                "expires_at": row.expires_at.isoformat() if row.expires_at else None,
            }
            for row in rows
        ]
    }


@router.post("/console/commands/{command_id}/result")
def record_console_command_result(
    command_id: uuid.UUID,
    payload: ConsoleCommandResultIn,
    endpoint: Endpoint = Depends(get_agent_endpoint),
    db: Session = Depends(get_db),
) -> dict:
    row = db.get(ConsoleCommand, command_id)
    if row is None or row.endpoint_id != endpoint.id:
        raise BadRequestError("Console command was not found for this endpoint.")
    updated = console_service.record_command_result(
        db,
        command_id=row.id,
        endpoint=endpoint,
        status=payload.status,
        output=payload.output,
        error=payload.error,
    )
    return {"id": str(updated.id), "status": updated.status}


@router.get("/forensics/collections/lease")
def lease_forensics_collection(
    endpoint: Endpoint = Depends(get_agent_endpoint),
    db: Session = Depends(get_db),
) -> dict:
    row = forensics.lease_collection(db, endpoint)
    if row is None:
        return {"collection": None}
    return {
        "collection": {
            "id": str(row.id),
            "artifacts": row.artifacts,
            "expires_at": row.expires_at.isoformat() if row.expires_at else None,
        }
    }


@router.post("/forensics/collections/{collection_id}/artifacts", status_code=201)
async def upload_forensics_artifact(
    collection_id: uuid.UUID,
    request: Request,
    endpoint: Endpoint = Depends(get_agent_endpoint),
    db: Session = Depends(get_db),
) -> dict:
    settings = request.app.state.settings
    collection = db.get(ForensicCollection, collection_id)
    if collection is None or collection.endpoint_id != endpoint.id:
        raise BadRequestError("Forensic collection was not found for this endpoint.")
    name = request.headers.get("x-artifact-name", "")
    artifact_type = request.headers.get("x-artifact-type", "")
    declared_sha = request.headers.get("x-artifact-sha256", "")
    declared_size = request.headers.get("content-length")
    try:
        size_hint = int(declared_size) if declared_size is not None else None
    except ValueError:
        size_hint = None
    if size_hint is not None and size_hint > settings.forensics_max_bytes:
        raise BadRequestError("Artifact exceeds the configured size limit.")
    data = bytearray()
    async for chunk in request.stream():
        data.extend(chunk)
        if len(data) > settings.forensics_max_bytes:
            raise BadRequestError("Artifact exceeds the configured size limit.")
    try:
        artifact = forensics.store_artifact(
            db,
            settings,
            endpoint=endpoint,
            collection_id=collection.id,
            name=name,
            artifact_type=artifact_type,
            reported_sha256=declared_sha,
            content=bytes(data),
        )
    except Exception:
        db.rollback()
        raise
    return {
        "id": str(artifact.id),
        "name": artifact.name,
        "size_bytes": artifact.size_bytes,
        "sha256": artifact.sha256,
        "sequence": artifact.sequence,
    }


@router.post("/forensics/collections/{collection_id}/complete")
def complete_forensics_collection(
    collection_id: uuid.UUID,
    payload: ForensicsCompleteRequest,
    endpoint: Endpoint = Depends(get_agent_endpoint),
    db: Session = Depends(get_db),
) -> dict:
    collection = db.get(ForensicCollection, collection_id)
    if collection is None or collection.endpoint_id != endpoint.id:
        raise BadRequestError("Forensic collection was not found for this endpoint.")
    row = forensics.complete_collection(
        db,
        endpoint=endpoint,
        collection_id=collection.id,
        status=payload.status,
        failure_reason=payload.failure_reason,
    )
    return {"id": str(row.id), "status": row.status}


@router.get("/policy/effective")
def agent_effective_policy(
    endpoint: Endpoint = Depends(get_agent_endpoint),
    db: Session = Depends(get_db),
) -> dict:
    return policy_profiles.resolve_for_endpoint(db, endpoint)


@router.get("/isolation")
def agent_isolation_state(
    endpoint: Endpoint = Depends(get_agent_endpoint),
) -> dict:
    return {"isolated": bool(endpoint.isolated), "reason": endpoint.isolation_reason}


class IsolationStateIn(BaseModel):
    isolated: bool
    reason: str = Field(default="", max_length=500)


@router.post("/isolation/state")
def report_isolation_state(
    payload: IsolationStateIn,
    endpoint: Endpoint = Depends(get_agent_endpoint),
    db: Session = Depends(get_db),
) -> dict:
    endpoint.isolated = payload.isolated
    endpoint.isolation_reason = payload.reason[:500] if payload.isolated else None
    record_audit(
        db,
        actor_type="agent",
        actor_id=str(endpoint.id),
        action="agent.isolation_state_reported",
        target_type="endpoint",
        target_id=str(endpoint.id),
        details={"isolated": payload.isolated, "reason": payload.reason[:200]},
        tenant_id=endpoint.tenant_id or "default",
    )
    db.commit()
    return {"endpoint_id": str(endpoint.id), "isolated": endpoint.isolated}
