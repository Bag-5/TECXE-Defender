"""Top-level API router aggregation."""

from __future__ import annotations

from fastapi import APIRouter

from tecxe_api.api.routes import (
    agent,
    alerts,
    auth,
    endpoints,
    enrollment,
    health,
    incidents,
    response,
    users,
)

api_router = APIRouter()
api_router.include_router(health.router)

v1_router = APIRouter(prefix="/api/v1")
v1_router.include_router(auth.router)
v1_router.include_router(users.router)
v1_router.include_router(enrollment.router)
v1_router.include_router(agent.router)
v1_router.include_router(endpoints.router)
v1_router.include_router(alerts.router)
v1_router.include_router(incidents.router)
v1_router.include_router(response.router)
api_router.include_router(v1_router)
