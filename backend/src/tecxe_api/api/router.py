"""Top-level API router aggregation."""

from __future__ import annotations

from fastapi import APIRouter

from tecxe_api.api.routes import (
    agent,
    alerts,
    auth,
    detection_eng,
    endpoints,
    enrollment,
    health,
    incidents,
    intel,
    metrics,
    response,
    users,
)

api_router = APIRouter()
api_router.include_router(health.router)
api_router.include_router(metrics.router)

v1_router = APIRouter(prefix="/api/v1")
v1_router.include_router(auth.router)
v1_router.include_router(users.router)
v1_router.include_router(enrollment.router)
v1_router.include_router(agent.router)
v1_router.include_router(endpoints.router)
v1_router.include_router(alerts.router)
v1_router.include_router(incidents.router)
v1_router.include_router(response.router)
v1_router.include_router(detection_eng.router)
v1_router.include_router(intel.router)
api_router.include_router(v1_router)
