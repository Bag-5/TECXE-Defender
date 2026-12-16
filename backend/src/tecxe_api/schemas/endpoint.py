"""Dashboard-facing endpoint, event, and audit schemas."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict


class HealthSampleOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    recorded_at: datetime
    agent_version: str
    uptime_seconds: float
    cpu_percent: float | None = None
    memory_percent: float | None = None
    disk_percent: float | None = None
    queue_pending: int | None = None
    queue_dropped: int | None = None
    collectors: dict[str, str] = {}


class EndpointOut(BaseModel):
    id: uuid.UUID
    hostname: str
    device_id: str
    os_name: str
    os_version: str
    architecture: str
    agent_version: str
    ip_address: str | None
    status: str
    registered_at: datetime
    last_seen_at: datetime | None
    latest_health: HealthSampleOut | None = None


class EventOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    event_id: str
    endpoint_id: uuid.UUID
    schema_version: str
    source: str
    category: str
    event_type: str
    occurred_at: datetime
    received_at: datetime
    payload: dict[str, Any]


class AuditLogOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    actor_type: str
    actor_id: str | None
    action: str
    target_type: str | None
    target_id: str | None
    ip_address: str | None
    details: dict[str, Any]
    created_at: datetime


class OverviewOut(BaseModel):
    endpoints_total: int
    endpoints_online: int
    endpoints_offline: int
    endpoints_revoked: int
    events_total: int
    events_last_24h: int
    events_by_category_last_24h: dict[str, int]
    recent_events: list[EventOut]
