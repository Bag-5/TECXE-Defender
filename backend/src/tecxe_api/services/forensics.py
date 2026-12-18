"""Phase 63: forensic artifact collection with approval and chain of custody.

Flow:
1. Analyst requests a collection (artifact types + reason) -> pending_approval.
2. A user with ``forensics:approve`` approves within the approval window.
3. The endpoint agent leases the approved job, uploads each artifact with its
   SHA-256, and marks the collection complete.
4. The backend re-computes SHA-256 on receipt, stores the bytes under the data
   directory, and writes a hash-chained custody record per artifact.
"""

from __future__ import annotations

import hashlib
import json
import re
import uuid
from datetime import timedelta
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from tecxe_api.core.config import Settings
from tecxe_api.core.errors import BadRequestError, ConflictError, NotFoundError
from tecxe_api.db.base import as_utc, utcnow
from tecxe_api.models import ForensicArtifact, ForensicCollection, Incident
from tecxe_api.services.audit import record_audit
from tecxe_api.services.tenancy import ensure_tenant

ALLOWED_ARTIFACTS = {
    "prefetch": "Windows Prefetch execution evidence",
    "event_logs": "Recent security/system event logs",
    "shell_history": "User shell history files",
    "memory_dump": "Bounded process memory dump (where permitted)",
    "autoruns": "Persistence / autostart entries",
    "process_list": "Running process snapshot",
    "network_connections": "Active network connection snapshot",
}
MAX_ARTIFACTS_PER_COLLECTION = 7
_SAFE_NAME = re.compile(r"[^A-Za-z0-9._-]+")


def storage_root(settings: Settings, tenant_id: str, collection_id: uuid.UUID) -> Path:
    base = Path(settings.artifact_write_dir or settings.data_dir or "data").resolve()
    root = (base / "forensics" / _SAFE_NAME.sub("_", tenant_id) / str(collection_id)).resolve()
    return root


def request_collection(
    db: Session,
    settings: Settings,
    *,
    tenant_id: str,
    actor: Any,
    endpoint_id: uuid.UUID,
    incident_id: uuid.UUID | None,
    artifacts: list[str],
    reason: str,
    ip_address: str | None,
) -> ForensicCollection:
    from tecxe_api.models import Endpoint

    endpoint = db.get(Endpoint, endpoint_id)
    if endpoint is None or endpoint.tenant_id != tenant_id:
        raise NotFoundError("Endpoint was not found.")
    if endpoint.status != "active":
        raise BadRequestError("Cannot collect forensics from a revoked endpoint.")
    if incident_id is not None:
        incident = db.get(Incident, incident_id)
        if incident is None or incident.tenant_id != tenant_id:
            raise NotFoundError("Incident was not found.")
    cleaned = list(dict.fromkeys(a.strip().lower() for a in artifacts if a and a.strip()))
    if not cleaned:
        raise BadRequestError("At least one artifact type is required.")
    invalid = sorted(set(cleaned) - set(ALLOWED_ARTIFACTS))
    if invalid:
        raise BadRequestError("Unsupported forensic artifact type.", details={"unsupported": invalid, "allowed": sorted(ALLOWED_ARTIFACTS)})
    if len(cleaned) > MAX_ARTIFACTS_PER_COLLECTION:
        raise BadRequestError("Too many artifact types requested.")
    if not reason.strip():
        raise BadRequestError("A reason is required for forensic collection.")
    now = utcnow()
    collection = ForensicCollection(
        tenant_id=tenant_id,
        endpoint_id=endpoint.id,
        incident_id=incident_id,
        artifacts=cleaned,
        reason=reason.strip()[:1000],
        status="pending_approval",
        requested_by_id=actor.id,
        created_at=now,
        expires_at=now + timedelta(seconds=settings.forensics_approval_ttl_seconds),
    )
    db.add(collection)
    db.flush()
    record_audit(
        db,
        actor_type="user",
        actor_id=str(actor.id),
        action="forensics.collection_requested",
        target_type="forensic_collection",
        target_id=str(collection.id),
        ip_address=ip_address,
        details={"endpoint_id": str(endpoint.id), "artifacts": cleaned, "reason": collection.reason},
        user_id=actor.id,
        tenant_id=tenant_id,
    )
    db.commit()
    db.refresh(collection)
    return collection


def decide_collection(
    db: Session,
    *,
    collection: ForensicCollection,
    actor: Any,
    approve: bool,
    reason: str,
    ip_address: str | None,
) -> ForensicCollection:
    now = utcnow()
    if collection.status != "pending_approval":
        raise ConflictError("Collection is no longer awaiting approval.", details={"status": collection.status})
    if collection.expires_at is not None and as_utc(collection.expires_at) <= now:
        collection.status = "expired"
        db.commit()
        raise ConflictError("Approval window has expired.", details={"status": "expired"})
    if collection.requested_by_id == actor.id:
        raise ConflictError("The requester cannot approve their own forensic collection.")
    collection.approved_by_id = actor.id if approve else None
    collection.approved_at = now if approve else None
    collection.status = "approved" if approve else "rejected"
    if not approve:
        collection.failure_reason = reason.strip()[:500] or "rejected by approver"
    record_audit(
        db,
        actor_type="user",
        actor_id=str(actor.id),
        action="forensics.collection_approved" if approve else "forensics.collection_rejected",
        target_type="forensic_collection",
        target_id=str(collection.id),
        ip_address=ip_address,
        details={"reason": reason.strip()[:500]},
        user_id=actor.id,
        tenant_id=collection.tenant_id,
    )
    db.commit()
    db.refresh(collection)
    return collection


def lease_collection(db: Session, endpoint: Any) -> ForensicCollection | None:
    now = utcnow()
    collection = db.scalar(
        select(ForensicCollection)
        .where(
            ForensicCollection.endpoint_id == endpoint.id,
            ForensicCollection.status == "approved",
        )
        .order_by(ForensicCollection.approved_at.asc())
        .limit(1)
        .with_for_update(skip_locked=True)
    )
    if collection is None:
        return None
    collection.status = "collecting"
    record_audit(
        db,
        actor_type="agent",
        actor_id=str(endpoint.id),
        action="forensics.collection_dispatched",
        target_type="forensic_collection",
        target_id=str(collection.id),
        tenant_id=collection.tenant_id,
    )
    db.commit()
    return collection


def _custody_digest(previous: str | None, artifact: ForensicArtifact) -> str:
    payload = {
        "prev": previous or "0" * 64,
        "collection_id": str(artifact.collection_id),
        "name": artifact.name,
        "artifact_type": artifact.artifact_type,
        "sha256": artifact.sha256,
        "size_bytes": artifact.size_bytes,
        "sequence": artifact.sequence,
        "collected_at": as_utc(artifact.collected_at).isoformat(),
    }
    return hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


def store_artifact(
    db: Session,
    settings: Settings,
    *,
    endpoint: Any,
    collection_id: uuid.UUID,
    name: str,
    artifact_type: str,
    reported_sha256: str,
    content: bytes,
) -> ForensicArtifact:
    collection = db.get(ForensicCollection, collection_id)
    if collection is None or collection.endpoint_id != endpoint.id:
        raise NotFoundError("Forensic collection was not found.")
    if collection.status != "collecting":
        raise ConflictError("Collection is not accepting artifacts.", details={"status": collection.status})
    safe_name = _SAFE_NAME.sub("_", name.strip())[:160] or "artifact"
    if not safe_name or safe_name in (".", ".."):
        raise BadRequestError("Invalid artifact name.")
    if artifact_type not in ALLOWED_ARTIFACTS:
        raise BadRequestError("Unsupported artifact type.", details={"allowed": sorted(ALLOWED_ARTIFACTS)})
    if artifact_type not in (collection.artifacts or []):
        raise BadRequestError("Artifact type was not requested for this collection.")
    if len(content) > settings.forensics_max_bytes:
        raise BadRequestError("Artifact exceeds the configured size limit.")
    digest = hashlib.sha256(content).hexdigest()
    existing = db.scalar(
        select(ForensicArtifact).where(
            ForensicArtifact.collection_id == collection.id, ForensicArtifact.name == safe_name
        )
    )
    if existing is not None:
        if existing.sha256 == digest:
            return existing
        raise ConflictError("An artifact with this name already exists with a different hash.")
    if reported_sha256 and reported_sha256.lower() != digest:
        raise BadRequestError("Artifact SHA-256 does not match the uploaded content.")
    root = storage_root(settings, collection.tenant_id, collection.id)
    root.mkdir(parents=True, exist_ok=True)
    stored_name = f"{len(collection.artifacts or []) and existing_seq(db, collection.id)}".replace(".", "")
    stored_file = root / f"{uuid.uuid4().hex}_{safe_name}"
    resolved = stored_file.resolve()
    if root not in resolved.parents:
        raise BadRequestError("Invalid artifact path.")
    resolved.write_bytes(content)
    previous = db.scalar(
        select(ForensicArtifact)
        .where(ForensicArtifact.collection_id == collection.id)
        .order_by(ForensicArtifact.sequence.desc())
        .limit(1)
    )
    sequence = (previous.sequence + 1) if previous is not None else 1
    artifact = ForensicArtifact(
        collection_id=collection.id,
        tenant_id=collection.tenant_id,
        name=safe_name,
        artifact_type=artifact_type,
        size_bytes=len(content),
        sha256=digest,
        storage_path=str(resolved),
        sequence=sequence,
        custody={},
        collected_at=utcnow(),
    )
    previous_digest = ((previous.custody or {}).get("chain_hash") if previous is not None else None) or None
    chain_hash = _custody_digest(previous_digest, artifact)
    artifact.custody = {
        "chain_hash": chain_hash,
        "prev_chain_hash": previous_digest,
        "chain": [
            {
                "sequence": sequence,
                "action": "collected",
                "endpoint_id": str(endpoint.id),
                "at": as_utc(artifact.collected_at).isoformat(),
                "sha256": digest,
                "reported_sha256": reported_sha256.lower() or digest,
                "prev_chain_hash": previous_digest,
                "chain_hash": chain_hash,
            }
        ],
    }
    db.add(artifact)
    record_audit(
        db,
        actor_type="agent",
        actor_id=str(endpoint.id),
        action="forensics.artifact_collected",
        target_type="forensic_artifact",
        target_id=str(artifact.id),
        details={"collection_id": str(collection.id), "name": safe_name, "sha256": digest, "size": len(content)},
        tenant_id=collection.tenant_id,
    )
    db.commit()
    db.refresh(artifact)
    return artifact


def existing_seq(db: Session, collection_id: uuid.UUID) -> int:
    count = db.scalar(
        select(ForensicArtifact.id).where(ForensicArtifact.collection_id == collection_id).limit(1)
    )
    return 1 if count is not None else 0


def complete_collection(
    db: Session, *, endpoint: Any, collection_id: uuid.UUID, status: str, failure_reason: str | None
) -> ForensicCollection:
    collection = db.get(ForensicCollection, collection_id)
    if collection is None or collection.endpoint_id != endpoint.id:
        raise NotFoundError("Forensic collection was not found.")
    if collection.status not in ("collecting", "approved"):
        raise ConflictError("Collection is not in progress.", details={"status": collection.status})
    now = utcnow()
    if status == "completed":
        collection.status = "completed"
        collection.completed_at = now
    else:
        collection.status = "failed"
        collection.failure_reason = (failure_reason or "collection failed")[:1000]
        collection.completed_at = now
    record_audit(
        db,
        actor_type="agent",
        actor_id=str(endpoint.id),
        action=f"forensics.collection_{collection.status}",
        target_type="forensic_collection",
        target_id=str(collection.id),
        details={"failure_reason": collection.failure_reason},
        tenant_id=collection.tenant_id,
    )
    db.commit()
    db.refresh(collection)
    return collection


def verify_custody(db: Session, collection: ForensicCollection) -> dict[str, Any]:
    artifacts = db.scalars(
        select(ForensicArtifact)
        .where(ForensicArtifact.collection_id == collection.id)
        .order_by(ForensicArtifact.sequence.asc())
    ).all()
    previous: str | None = None
    problems: list[str] = []
    for artifact in artifacts:
        custody = artifact.custody or {}
        expected = _custody_digest(previous, artifact)
        if custody.get("chain_hash") != expected:
            problems.append(f"artifact {artifact.sequence} chain hash mismatch")
        path = Path(artifact.storage_path)
        if not path.is_file():
            problems.append(f"artifact {artifact.sequence} file missing")
        else:
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            if digest != artifact.sha256:
                problems.append(f"artifact {artifact.sequence} stored bytes altered")
        previous = custody.get("chain_hash")
    return {
        "ok": not problems,
        "collection_id": str(collection.id),
        "artifact_count": len(artifacts),
        "problems": problems,
        "chain_tip": previous,
    }


def collection_for_tenant(db: Session, collection_id: uuid.UUID, tenant_id: str) -> ForensicCollection:
    collection = db.get(ForensicCollection, collection_id)
    return ensure_tenant(collection, tenant_id, "Forensic collection")
