"""Phase 64: scalable telemetry retention and archive.

Hot events live in Postgres/SQLite. A daily in-process job (no new service)
compresses events older than ``hot_days`` to gzip JSONL files under the data
directory, records SHA-256 in ``telemetry_archives``, and deletes the hot rows.
Archives older than ``archive_days`` are purged from disk and metadata is
removed. Each tenant controls its own policy.
"""

from __future__ import annotations

import gzip
import hashlib
import json
import uuid
from datetime import timedelta
from pathlib import Path
from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from tecxe_api.core.config import Settings
from tecxe_api.core.errors import BadRequestError, NotFoundError
from tecxe_api.db.base import as_utc, utcnow
from tecxe_api.models import Event, EventRelationship, RetentionPolicy, TelemetryArchive
from tecxe_api.services import jobs
from tecxe_api.services.audit import record_audit

MAX_EVENTS_PER_ARCHIVE = 20_000
ARCHIVE_FORMAT = "jsonl.gz"


def get_policy(db: Session, tenant_id: str) -> RetentionPolicy:
    policy = db.scalar(select(RetentionPolicy).where(RetentionPolicy.tenant_id == tenant_id))
    if policy is None:
        policy = RetentionPolicy(tenant_id=tenant_id, hot_days=30, archive_days=365, enabled=False)
        db.add(policy)
        db.flush()
    return policy


def update_policy(
    db: Session,
    *,
    tenant_id: str,
    actor: Any,
    hot_days: int | None,
    archive_days: int | None,
    enabled: bool | None,
    ip_address: str | None,
) -> RetentionPolicy:
    policy = get_policy(db, tenant_id)
    new_hot = hot_days if hot_days is not None else policy.hot_days
    new_archive = archive_days if archive_days is not None else policy.archive_days
    if not (1 <= new_hot <= 3650):
        raise BadRequestError("hot_days must be between 1 and 3650.")
    if not (new_hot <= new_archive <= 3650):
        raise BadRequestError("archive_days must be >= hot_days and <= 3650.")
    policy.hot_days = new_hot
    policy.archive_days = new_archive
    if enabled is not None:
        policy.enabled = enabled
    policy.updated_by_id = getattr(actor, "id", None)
    policy.updated_at = utcnow()
    record_audit(
        db,
        actor_type="user",
        actor_id=str(actor.id),
        action="retention.policy_updated",
        target_type="retention_policy",
        target_id=str(policy.id),
        ip_address=ip_address,
        details={"hot_days": new_hot, "archive_days": new_archive, "enabled": policy.enabled},
        user_id=actor.id,
        tenant_id=tenant_id,
    )
    db.commit()
    db.refresh(policy)
    return policy


def _archive_dir(settings: Settings, tenant_id: str) -> Path:
    base = Path(settings.artifact_write_dir or settings.data_dir or "data").resolve()
    safe = "".join(ch if ch.isalnum() or ch in "-_" else "_" for ch in tenant_id)
    root = (base / "archives" / safe).resolve()
    root.mkdir(parents=True, exist_ok=True)
    return root


def archive_for_tenant(
    db: Session, settings: Settings, tenant_id: str, *, now: Any = None
) -> dict[str, Any]:
    now = now or utcnow()
    policy = get_policy(db, tenant_id)
    if not policy.enabled:
        return {"tenant_id": tenant_id, "archived": 0, "deleted_rows": 0, "purged_archives": 0, "skipped": True}
    hot_cutoff = now - timedelta(days=policy.hot_days)
    hot_rows = list(
        db.scalars(
            select(Event)
            .where(Event.tenant_id == tenant_id, Event.occurred_at < hot_cutoff)
            .order_by(Event.occurred_at.asc())
            .limit(MAX_EVENTS_PER_ARCHIVE)
        ).all()
    )
    archived_count = 0
    purged = 0
    deleted_rows = 0
    if hot_rows:
        period_start = as_utc(hot_rows[0].occurred_at)
        period_end = as_utc(hot_rows[-1].occurred_at) + timedelta(microseconds=1)
        directory = _archive_dir(settings, tenant_id)
        stamp = f"{period_start.strftime('%Y%m%dT%H%M%S')}_{uuid.uuid4().hex[:8]}"
        path = (directory / f"events_{stamp}.jsonl.gz").resolve()
        if directory not in path.parents:
            raise BadRequestError("Invalid archive path.")
        digest = hashlib.sha256()
        with gzip.open(path, "wb") as handle:
            for event in hot_rows:
                record = {
                    "id": str(event.id),
                    "event_id": event.event_id,
                    "endpoint_id": str(event.endpoint_id),
                    "schema_version": event.schema_version,
                    "source": event.source,
                    "category": event.category,
                    "event_type": event.event_type,
                    "occurred_at": as_utc(event.occurred_at).isoformat(),
                    "received_at": as_utc(event.received_at).isoformat(),
                    "payload": event.payload or {},
                    "tenant_id": event.tenant_id,
                }
                line = json.dumps(record, sort_keys=True, separators=(",", ":")).encode("utf-8") + b"\n"
                handle.write(line)
                digest.update(line)
        size = path.stat().st_size
        archive = TelemetryArchive(
            tenant_id=tenant_id,
            period_start=period_start,
            period_end=period_end,
            format=ARCHIVE_FORMAT,
            path=str(path),
            sha256=digest.hexdigest(),
            row_count=len(hot_rows),
            size_bytes=size,
            created_at=utcnow(),
        )
        db.add(archive)
        ids = [event.id for event in hot_rows]
        db.execute(delete(EventRelationship).where(EventRelationship.source_event_id.in_(ids)))
        db.execute(delete(EventRelationship).where(EventRelationship.target_event_id.in_(ids)))
        result = db.execute(delete(Event).where(Event.id.in_(ids)))
        deleted_rows = int(result.rowcount or 0)
        archived_count = len(hot_rows)
        record_audit(
            db,
            actor_type="system",
            actor_id="retention_job",
            action="retention.archived",
            target_type="telemetry_archive",
            target_id=str(archive.id),
            details={"rows": archived_count, "sha256": archive.sha256, "size_bytes": size},
            tenant_id=tenant_id,
        )
    expiry_cutoff = now - timedelta(days=policy.archive_days)
    old_archives = db.scalars(
        select(TelemetryArchive).where(
            TelemetryArchive.tenant_id == tenant_id,
            TelemetryArchive.period_end < expiry_cutoff,
        )
    ).all()
    for archive in old_archives:
        try:
            path = Path(archive.path)
            if path.is_file():
                path.unlink()
        except OSError:
            pass
        db.delete(archive)
        purged += 1
        record_audit(
            db,
            actor_type="system",
            actor_id="retention_job",
            action="retention.archive_purged",
            target_type="telemetry_archive",
            target_id=str(archive.id),
            details={"period_end": as_utc(archive.period_end).isoformat()},
            tenant_id=tenant_id,
        )
    db.commit()
    return {
        "tenant_id": tenant_id,
        "archived": archived_count,
        "deleted_rows": deleted_rows,
        "purged_archives": purged,
    }


def run_retention(db: Session, settings: Settings) -> list[dict[str, Any]]:
    tenant_ids = set(db.scalars(select(RetentionPolicy.tenant_id)).all())
    outputs = []
    for tenant_id in sorted(tenant_ids):
        policy = db.scalar(select(RetentionPolicy).where(RetentionPolicy.tenant_id == tenant_id))
        if policy is None or not policy.enabled:
            continue
        outputs.append(archive_for_tenant(db, settings, tenant_id))
    return outputs


def restore_archive(db: Session, archive: TelemetryArchive, tenant_id: str) -> dict[str, Any]:
    if archive.tenant_id != tenant_id:
        raise NotFoundError("Archive was not found.")
    path = Path(archive.path)
    if not path.is_file():
        raise NotFoundError("Archive file is missing from storage.")
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != archive.sha256:
        raise BadRequestError("Archive failed integrity verification.")
    return {"archive_id": str(archive.id), "exists": True, "sha256": archive.sha256, "row_count": archive.row_count}


@jobs.register("retention.archive_events")
def _job_archive_events(db: Session, payload: dict) -> None:
    from tecxe_api.core.config import get_settings

    run_retention(db, get_settings())
