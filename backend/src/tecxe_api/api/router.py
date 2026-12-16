"""Top-level API router aggregation."""

from __future__ import annotations

from fastapi import APIRouter

from tecxe_api.api.routes import health

api_router = APIRouter()
api_router.include_router(health.router)
