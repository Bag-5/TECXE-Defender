"""Enrollment token schemas (Phase 09)."""

from __future__ import annotations

import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field


class EnrollmentTokenCreate(BaseModel):
    label: str = Field(default="", max_length=200)
    ttl_seconds: int | None = Field(default=None, ge=60, le=86400)


class EnrollmentTokenCreated(BaseModel):
    id: uuid.UUID
    token: str
    label: str
    expires_at: datetime


class EnrollmentTokenOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    label: str
    created_at: datetime
    expires_at: datetime
    used_at: datetime | None = None
    used_by_endpoint_id: uuid.UUID | None = None
    revoked_at: datetime | None = None
