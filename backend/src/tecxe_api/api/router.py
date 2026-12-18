"""Top-level API router aggregation."""

from __future__ import annotations

from fastapi import APIRouter

from tecxe_api.api.routes import (
    agent,
    agent_enterprise,
    ai_ops,
    alerts,
    apikeys,
    auth,
    console,
    detection_eng,
    endpoints,
    enrollment,
    enterprise,
    forensics,
    health,
    hunting,
    identity,
    incidents,
    intel,
    metrics,
    notifications,
    playbooks,
    response,
    retention,
    siem,
    ticketing,
    users,
)

api_router = APIRouter()
api_router.include_router(health.router)
api_router.include_router(metrics.router)

v1_router = APIRouter(prefix="/api/v1")
v1_router.include_router(auth.router)
v1_router.include_router(identity.auth_router)
v1_router.include_router(identity.sso_router)
v1_router.include_router(identity.scim_router)
v1_router.include_router(users.router)
v1_router.include_router(enrollment.router)
v1_router.include_router(agent.router)
v1_router.include_router(agent_enterprise.router)
v1_router.include_router(endpoints.router)
v1_router.include_router(alerts.router)
v1_router.include_router(incidents.router)
v1_router.include_router(response.router)
v1_router.include_router(detection_eng.router)
v1_router.include_router(intel.router)
# Phases 59-80
v1_router.include_router(hunting.router)
v1_router.include_router(console.router)
v1_router.include_router(forensics.router)
v1_router.include_router(retention.router)
v1_router.include_router(playbooks.router)
v1_router.include_router(notifications.router)
v1_router.include_router(ticketing.router)
v1_router.include_router(siem.router)
v1_router.include_router(apikeys.router)
v1_router.include_router(ai_ops.router)
v1_router.include_router(enterprise.router)
api_router.include_router(v1_router)
