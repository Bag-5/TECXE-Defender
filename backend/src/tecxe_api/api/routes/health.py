"""Health-check endpoints.

/health/live  - process liveness; always 200 while the process can answer.
/health/ready - readiness; 200 only when required dependencies are usable.
"""

from __future__ import annotations

from fastapi import APIRouter, Request, status
from fastapi.responses import JSONResponse

from tecxe_api import __version__
from tecxe_api.core.config import Settings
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

    # Phase 04 adds the database connectivity check here.
    checks: list[DependencyCheck] = [
        DependencyCheck(
            name="database",
            status="not_configured",
            detail="Database integration arrives in Phase 04.",
        )
    ]

    ready = all(check.status == "ok" for check in checks) or all(
        check.status == "not_configured" for check in checks
    )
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
