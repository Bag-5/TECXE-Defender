"""Health-check endpoints.

/health/live  - process liveness; always 200 while the process can answer.
/health/ready - readiness; 200 only when required dependencies are usable.
"""

from __future__ import annotations

from fastapi import APIRouter, Request, status
from fastapi.responses import JSONResponse

from tecxe_api import __version__
from tecxe_api.core.config import Settings
from tecxe_api.db.session import ping_database
from tecxe_api.schemas.health import DependencyCheck, LivenessResponse, ReadinessResponse

router = APIRouter(prefix="/health", tags=["health"])


def _settings(request: Request) -> Settings:
    return request.app.state.settings


@router.get("/live", response_model=LivenessResponse)
async def liveness(request: Request) -> LivenessResponse:
    settings = _settings(request)
    return LivenessResponse(service=settings.app_name, version=__version__)


@router.get(
    "/ready",
    response_model=ReadinessResponse,
    responses={503: {"model": ReadinessResponse}},
)
async def readiness(request: Request) -> ReadinessResponse | JSONResponse:
    settings = _settings(request)
    engine = getattr(request.app.state, "engine", None)
    checks: list[DependencyCheck] = []

    if engine is None:
        checks.append(
            DependencyCheck(
                name="database",
                status="not_configured",
                detail="DATABASE_URL is not configured.",
            )
        )
    else:
        ok, detail = ping_database(engine)
        checks.append(
            DependencyCheck(
                name="database",
                status="ok" if ok else "unavailable",
                detail=None if ok else detail,
            )
        )

    ready = all(check.status in ("ok", "not_configured") for check in checks)
    payload = ReadinessResponse(
        status="ready" if ready else "degraded",
        service=settings.app_name,
        version=__version__,
        checks=checks,
    )
    if not ready:
        return JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            content=payload.model_dump(),
        )
    return payload
