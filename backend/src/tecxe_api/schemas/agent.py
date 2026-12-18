"""Agent-facing schemas: enrollment, heartbeat, and event ingestion (Phases 09-10)."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Annotated, Literal

from pydantic import BaseModel, Field, field_validator

MAX_EVENTS_PER_BATCH = 500
MAX_STRING = 512

_SOURCE_VALUES = (
    "process",
    "file",
    "network",
    "account",
    "system",
    "agent",
    "detection",
)
_CATEGORY_VALUES = ("process", "file", "network", "account", "system", "agent", "detection")


class EnrollRequest(BaseModel):
    token: str = Field(min_length=16, max_length=512)
    hostname: str = Field(min_length=1, max_length=255)
    device_id: str = Field(min_length=1, max_length=255)
    os_name: str = Field(default="", max_length=100)
    os_version: str = Field(default="", max_length=100)
    architecture: str = Field(default="", max_length=64)
    agent_version: str = Field(default="", max_length=64)


class EnrollResponse(BaseModel):
    endpoint_id: uuid.UUID
    credential: str
    server_time: datetime


class HeartbeatRequest(BaseModel):
    agent_version: str = Field(default="", max_length=64)
    uptime_seconds: float = Field(default=0.0, ge=0.0)
    cpu_percent: float | None = Field(default=None, ge=0.0, le=100.0)
    memory_percent: float | None = Field(default=None, ge=0.0, le=100.0)
    disk_percent: float | None = Field(default=None, ge=0.0, le=100.0)
    queue_pending: int | None = Field(default=None, ge=0)
    queue_dropped: int | None = Field(default=None, ge=0)
    collectors: dict[str, str] = Field(default_factory=dict)
    integrity: dict = Field(default_factory=dict)
    resources: dict = Field(default_factory=dict)
    policy_version: int = Field(default=0, ge=0)


class HeartbeatResponse(BaseModel):
    status: Literal["ok"] = "ok"
    server_time: datetime
    policy_version: int = 0


class EventIn(BaseModel):
    event_id: Annotated[str, Field(min_length=8, max_length=64)]
    schema_version: Literal["1.0"] = "1.0"
    source: str = Field(min_length=1, max_length=64)
    category: str = Field(min_length=1, max_length=64)
    event_type: str = Field(min_length=1, max_length=100)
    occurred_at: datetime
    payload: dict = Field(default_factory=dict)

    @field_validator("event_id")
    @classmethod
    def _validate_event_id(cls, value: str) -> str:
        try:
            return str(uuid.UUID(value))
        except (ValueError, AttributeError):
            raise ValueError("event_id must be a UUID") from None

    @field_validator("occurred_at")
    @classmethod
    def _require_timezone(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            raise ValueError("occurred_at must include a timezone offset")
        return value

    @field_validator("source")
    @classmethod
    def _validate_source(cls, value: str) -> str:
        if value not in _SOURCE_VALUES:
            raise ValueError(f"source must be one of {', '.join(_SOURCE_VALUES)}")
        return value

    @field_validator("category")
    @classmethod
    def _validate_category(cls, value: str) -> str:
        if value not in _CATEGORY_VALUES:
            raise ValueError(f"category must be one of {', '.join(_CATEGORY_VALUES)}")
        return value

    @field_validator("payload")
    @classmethod
    def _bound_payload(cls, value: dict) -> dict:
        # Keep stored event payloads bounded; oversized payloads are rejected, not truncated.
        import json

        encoded = json.dumps(value, default=str)
        if len(encoded.encode("utf-8")) > 16_384:
            raise ValueError("payload exceeds 16 KiB")
        return value


class EventBatchRequest(BaseModel):
    events: list[dict] = Field(min_length=1, max_length=MAX_EVENTS_PER_BATCH)


class EventResultItem(BaseModel):
    event_id: str
    status: Literal["accepted", "duplicate", "rejected"]
    reason: str | None = None


class EventBatchResponse(BaseModel):
    results: list[EventResultItem]
    accepted: int
    duplicate: int
    rejected: int


class AgentResponseActionOut(BaseModel):
    id: uuid.UUID
    action_type: Literal[
        "terminate_process",
        "quarantine_file",
        "isolate_host",
        "restore_network",
        "kill_process_tree",
        "delete_persistence_entry",
        "block_file_hash",
        "restore_quarantined_file",
    ]
    parameters: dict
    execution_expires_at: datetime
    dispatch_expires_at: datetime


class AgentResponseActionsOut(BaseModel):
    actions: list[AgentResponseActionOut]
    server_time: datetime


class AgentResponseResultIn(BaseModel):
    result_id: uuid.UUID
    status: Literal["succeeded", "failed", "verification_failed"]
    result: dict = Field(default_factory=dict)

    @field_validator("result")
    @classmethod
    def _bound_result(cls, value: dict) -> dict:
        import json

        if len(json.dumps(value, default=str).encode("utf-8")) > 8192:
            raise ValueError("result exceeds 8 KiB")
        return value
