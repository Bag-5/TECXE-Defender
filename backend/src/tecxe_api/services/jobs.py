"""Phase 35: lightweight background jobs stored in the main database.

- No broker process: jobs are rows in `jobs`, claimed with a lease.
- On PostgreSQL, claiming uses FOR UPDATE SKIP LOCKED, so several backend
  processes can share the queue safely.
- The worker is one daemon thread inside the API process (off by default in tests),
  so it costs no extra RAM beyond the handlers it runs.
- Failures retry with exponential backoff, then move to `dead` (dead-letter).
"""

from __future__ import annotations

import threading
import traceback
from collections.abc import Callable
from datetime import timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from tecxe_api.core.logging import get_logger
from tecxe_api.core.metrics import metrics
from tecxe_api.db.base import as_utc, utcnow
from tecxe_api.models.ops import Job

logger = get_logger(__name__)

JobHandler = Callable[[Session, dict], None]
_HANDLERS: dict[str, JobHandler] = {}

LEASE_SECONDS = 300
MAX_BACKOFF_SECONDS = 3600


def register(kind: str) -> Callable[[JobHandler], JobHandler]:
    def decorator(fn: JobHandler) -> JobHandler:
        _HANDLERS[kind] = fn
        return fn

    return decorator


def registered_kinds() -> list[str]:
    return sorted(_HANDLERS)


def enqueue(
    db: Session,
    kind: str,
    payload: dict | None = None,
    *,
    delay_seconds: float = 0,
    max_attempts: int = 3,
) -> Job:
    if kind not in _HANDLERS:
        raise ValueError(f"unknown job kind: {kind}")
    job = Job(
        kind=kind,
        payload=payload or {},
        status="queued",
        attempts=0,
        max_attempts=max(1, max_attempts),
        run_after=utcnow() + timedelta(seconds=max(0.0, delay_seconds)),
    )
    db.add(job)
    db.flush()
    metrics.inc("tecxe_jobs_enqueued_total", kind=kind)
    return job


def _claim(db: Session) -> Job | None:
    now = utcnow()
    stmt = (
        select(Job)
        .where(Job.status.in_(("queued", "running")), Job.run_after <= now)
        .order_by(Job.run_after)
        .limit(10)
    )
    if db.bind is not None and db.bind.dialect.name == "postgresql":
        stmt = stmt.with_for_update(skip_locked=True)
    for job in db.scalars(stmt):
        # A running job whose lease has not expired belongs to another worker.
        if job.status == "running" and job.locked_until and as_utc(job.locked_until) > now:
            continue
        job.status = "running"
        job.attempts += 1
        job.locked_until = now + timedelta(seconds=LEASE_SECONDS)
        db.commit()
        return job
    db.commit()
    return None


def run_once(session_factory: sessionmaker[Session]) -> bool:
    """Claim and run a single job. Returns True when a job was processed."""
    with session_factory() as db:
        job = _claim(db)
        if job is None:
            return False
        handler = _HANDLERS.get(job.kind)
        try:
            if handler is None:
                raise RuntimeError(f"no handler registered for {job.kind}")
            handler(db, dict(job.payload or {}))
            job.status = "succeeded"
            job.finished_at = utcnow()
            job.locked_until = None
            job.last_error = None
            db.commit()
            metrics.inc("tecxe_jobs_finished_total", kind=job.kind, status="succeeded")
        except Exception as exc:
            db.rollback()
            job = db.get(Job, job.id)
            assert job is not None
            job.last_error = "".join(traceback.format_exception_only(type(exc), exc))[:2000]
            job.locked_until = None
            if job.attempts >= job.max_attempts:
                job.status = "dead"
                job.finished_at = utcnow()
            else:
                job.status = "queued"
                backoff = min(MAX_BACKOFF_SECONDS, 2 ** job.attempts * 5)
                job.run_after = utcnow() + timedelta(seconds=backoff)
            db.commit()
            metrics.inc("tecxe_jobs_finished_total", kind=job.kind, status=job.status)
            logger.warning(
                "job failed",
                extra={"event": "job_failed", "kind": job.kind, "attempts": job.attempts},
            )
        return True


# Recurring jobs: (kind, interval seconds, payload builder from settings, enabled check).
RECURRING: list[tuple[str, int, Callable[[object], dict], Callable[[object], bool]]] = [
    ("agent.heartbeat_gap_check", 300, lambda s: {"gap_minutes": getattr(s, "heartbeat_gap_alert_minutes", 15)}, lambda s: True),
    ("intel.refresh_feeds", 3600, lambda s: {}, lambda s: bool(getattr(s, "intel_feeds_enabled", True))),
    ("intel.expire", 86400, lambda s: {}, lambda s: True),
    ("vuln.scan", 86400, lambda s: {}, lambda s: bool(getattr(s, "vuln_scan_enabled", False))),
    ("maintenance.purge_finished_jobs", 86400, lambda s: {"older_than_days": 7}, lambda s: True),
    # Phases 59-80 recurring work (all in-process on the existing job worker).
    ("notifications.deliver_pending", 60, lambda s: {}, lambda s: True),
    ("siem.export_targets", 300, lambda s: {}, lambda s: True),
    ("ticketing.sync_all", 300, lambda s: {}, lambda s: True),
    ("retention.archive_events", 3600, lambda s: {}, lambda s: True),
    ("compliance.generate_reports", 86400, lambda s: {"frameworks": ["cis"]}, lambda s: True),
]


def schedule_recurring(db: Session, settings: object) -> list[str]:
    """Enqueue recurring jobs that are due. Safe to call from several processes."""
    from sqlalchemy import func

    queued: list[str] = []
    now = utcnow()
    for kind, interval, build, enabled in RECURRING:
        if kind not in _HANDLERS or not enabled(settings):
            continue
        pending = db.scalar(select(func.count()).select_from(Job).where(Job.kind == kind, Job.status.in_(("queued", "running"))))
        if pending:
            continue
        last = db.scalar(select(func.max(Job.created_at)).where(Job.kind == kind))
        if last is not None and (now - as_utc(last)).total_seconds() < interval:
            continue
        enqueue(db, kind, build(settings))
        queued.append(kind)
    db.commit()
    return queued


class JobWorker:
    """Single daemon thread that polls for due jobs and schedules recurring ones."""

    def __init__(
        self, session_factory: sessionmaker[Session], poll_seconds: float = 2.0, settings: object | None = None
    ) -> None:
        self._factory = session_factory
        self._poll = poll_seconds
        self._settings = settings
        self._last_schedule = 0.0
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        if self._thread is not None:
            return
        self._thread = threading.Thread(target=self._loop, name="tecxe-jobs", daemon=True)
        self._thread.start()

    def stop(self, timeout: float = 5.0) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout)

    def _loop(self) -> None:
        import time as _time

        while not self._stop.is_set():
            if self._settings is not None and _time.monotonic() - self._last_schedule >= 60:
                self._last_schedule = _time.monotonic()
                try:
                    with self._factory() as db:
                        schedule_recurring(db, self._settings)
                except Exception:  # pragma: no cover
                    logger.exception("job scheduler error", extra={"event": "job_scheduler_error"})
            try:
                busy = run_once(self._factory)
            except Exception:  # pragma: no cover - keeps the worker alive on DB blips
                logger.exception("job worker error", extra={"event": "job_worker_error"})
                busy = False
            if not busy:
                self._stop.wait(self._poll)


@register("maintenance.purge_finished_jobs")
def _purge_finished_jobs(db: Session, payload: dict) -> None:
    days = int(payload.get("older_than_days", 7))
    cutoff = utcnow() - timedelta(days=max(1, days))
    for job in db.scalars(
        select(Job).where(Job.status.in_(("succeeded", "dead")), Job.finished_at < cutoff)
    ):
        db.delete(job)
