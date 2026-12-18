"""Phase 58: sandbox / file reputation verdicts, gated by approval.

Workflow: analyst requests a verdict for a hash on an alert -> an admin
approves (a different user unless self-approval is allowed) -> the
`sandbox.lookup` job asks the configured provider -> the verdict is attached
to the submission and to the alert's evidence.

Privacy: only the SHA-256 hash leaves the network. Uploading file contents
is not implemented, because it would need agent-side file retrieval
(forensic collection, Phase 63) and explicit data-sharing approval.

Providers: "virustotal" (needs `VIRUSTOTAL_API_KEY`). With no provider
configured the feature reports `disabled` and nothing is sent anywhere.
"""

from __future__ import annotations

from sqlalchemy.orm import Session
from sqlalchemy.orm.attributes import flag_modified

from tecxe_api.core.config import get_settings
from tecxe_api.db.base import utcnow
from tecxe_api.models import Alert, SandboxSubmission
from tecxe_api.services import jobs
from tecxe_api.services.enrichment import _virustotal


def provider_name(settings) -> str | None:  # type: ignore[no-untyped-def]
    return "virustotal" if settings.virustotal_api_key else None


def verdict_from(result: dict) -> tuple[str, int | None]:
    if not result or result.get("error"):
        return "error", None
    if result.get("found") is False:
        return "unknown", 0
    malicious = int(result.get("malicious") or 0)
    suspicious = int(result.get("suspicious") or 0)
    score = min(100, malicious * 10 + suspicious * 5)
    if malicious >= 5:
        return "malicious", score
    if malicious or suspicious >= 3:
        return "suspicious", score
    return "clean", score


def run_lookup(db: Session, submission: SandboxSubmission, settings=None) -> SandboxSubmission:  # type: ignore[no-untyped-def]
    settings = settings or get_settings()
    result = _virustotal(settings, "sha256", submission.sha256) or {"error": "no provider configured"}
    if result.get("error") == "rate_limited":
        raise RuntimeError("provider rate limited")  # job retries with backoff
    verdict, score = verdict_from(result)
    submission.status = "completed" if verdict != "error" else "failed"
    submission.verdict = verdict
    submission.score = score
    submission.details = result
    submission.updated_at = utcnow()
    if submission.alert_id is not None:
        alert = db.get(Alert, submission.alert_id)
        if alert is not None:
            evidence = dict(alert.evidence or {})
            evidence.setdefault("sandbox", []).append(
                {"sha256": submission.sha256, "provider": submission.provider, "verdict": verdict, "score": score}
            )
            alert.evidence = evidence
            flag_modified(alert, "evidence")
    db.commit()
    return submission


@jobs.register("sandbox.lookup")
def _lookup_job(db: Session, payload: dict) -> None:
    import uuid

    submission = db.get(SandboxSubmission, uuid.UUID(str(payload["submission_id"])))
    if submission is not None and submission.status == "approved":
        run_lookup(db, submission)
