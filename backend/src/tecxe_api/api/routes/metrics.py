"""Phase 34: Prometheus-format metrics endpoint.

Disabled (404) unless METRICS_TOKEN is set; callers must send
`Authorization: Bearer <METRICS_TOKEN>`. Queue depth gauges are computed
on scrape, so there is no background cost when nobody is reading.
"""

from __future__ import annotations

import hmac

from fastapi import APIRouter, HTTPException, Request, status
from fastapi.responses import PlainTextResponse
from sqlalchemy import func, select

from tecxe_api.core.metrics import metrics
from tecxe_api.models.ops import JOB_STATUSES, Job

router = APIRouter(tags=["metrics"])


@router.get("/metrics", response_class=PlainTextResponse, include_in_schema=False)
def read_metrics(request: Request) -> PlainTextResponse:
    settings = request.app.state.settings
    token = settings.metrics_token.get_secret_value() if settings.metrics_token else ""
    if not token:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Not Found")
    auth = request.headers.get("authorization", "")
    supplied = auth[7:] if auth.lower().startswith("bearer ") else ""
    if not hmac.compare_digest(supplied.encode(), token.encode()):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Unauthorized")

    factory = getattr(request.app.state, "session_factory", None)
    if factory is not None:
        try:
            with factory() as db:
                counts = dict(db.execute(select(Job.status, func.count()).group_by(Job.status)).all())
            for job_status in JOB_STATUSES:
                metrics.set("tecxe_jobs", float(counts.get(job_status, 0)), status=job_status)
        except Exception:  # table missing before migration, or DB unavailable
            metrics.inc("tecxe_metrics_scrape_errors_total")
    return PlainTextResponse(metrics.render(), media_type="text/plain; version=0.0.4")
