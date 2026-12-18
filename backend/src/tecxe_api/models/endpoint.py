"""Endpoint, enrollment token, agent credential, and health models (Phases 07, 09, 10)."""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import Boolean, Float, ForeignKey, Integer, String, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from tecxe_api.db.base import Base, JsonType, UtcDateTime, utcnow


class Endpoint(Base):
    __tablename__ = "endpoints"

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    hostname: Mapped[str] = mapped_column(String(255), nullable=False)
    device_id: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    os_name: Mapped[str] = mapped_column(String(100), nullable=False, default="")
    os_version: Mapped[str] = mapped_column(String(100), nullable=False, default="")
    architecture: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    agent_version: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    ip_address: Mapped[str | None] = mapped_column(String(64), nullable=True)
    # Provisioning state: active (usable) or revoked (credential permanently disabled).
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="active")
    registered_at: Mapped[datetime] = mapped_column(UtcDateTime, nullable=False, default=utcnow)
    last_seen_at: Mapped[datetime | None] = mapped_column(UtcDateTime, nullable=True)
    updated_at: Mapped[datetime] = mapped_column(
        UtcDateTime, nullable=False, default=utcnow, onupdate=utcnow
    )
    # Phases 75/77: tenant scope and host group tags.
    tenant_id: Mapped[str] = mapped_column(String(36), nullable=False, default="default", index=True)
    tags: Mapped[list] = mapped_column(JsonType, nullable=False, default=list)
    # Phase 65: network isolation state reported by the endpoint agent.
    isolated: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    isolation_reason: Mapped[str | None] = mapped_column(String(500), nullable=True)

    credentials: Mapped[list["AgentCredential"]] = relationship(
        back_populates="endpoint", cascade="all, delete-orphan"
    )


class EnrollmentToken(Base):
    __tablename__ = "enrollment_tokens"

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    label: Mapped[str] = mapped_column(String(200), nullable=False, default="")
    created_by_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(UtcDateTime, nullable=False, default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(UtcDateTime, nullable=False)
    used_at: Mapped[datetime | None] = mapped_column(UtcDateTime, nullable=True)
    used_by_endpoint_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("endpoints.id", ondelete="SET NULL"), nullable=True
    )
    revoked_at: Mapped[datetime | None] = mapped_column(UtcDateTime, nullable=True)


class AgentCredential(Base):
    __tablename__ = "agent_credentials"

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    endpoint_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("endpoints.id", ondelete="CASCADE"), nullable=False, index=True
    )
    secret_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(UtcDateTime, nullable=False, default=utcnow)
    last_used_at: Mapped[datetime | None] = mapped_column(UtcDateTime, nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(UtcDateTime, nullable=True)

    endpoint: Mapped[Endpoint] = relationship(back_populates="credentials")


class EndpointHealth(Base):
    __tablename__ = "endpoint_health"
    __table_args__ = (UniqueConstraint("endpoint_id", "recorded_at", name="uq_endpoint_health_sample"),)

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    endpoint_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("endpoints.id", ondelete="CASCADE"), nullable=False, index=True
    )
    recorded_at: Mapped[datetime] = mapped_column(UtcDateTime, nullable=False, default=utcnow)
    agent_version: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    uptime_seconds: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    cpu_percent: Mapped[float | None] = mapped_column(Float, nullable=True)
    memory_percent: Mapped[float | None] = mapped_column(Float, nullable=True)
    disk_percent: Mapped[float | None] = mapped_column(Float, nullable=True)
    queue_pending: Mapped[int | None] = mapped_column(Integer, nullable=True)
    queue_dropped: Mapped[int | None] = mapped_column(Integer, nullable=True)
    collectors: Mapped[dict] = mapped_column(JsonType, nullable=False, default=dict)
    # Phases 37/43: self-protection and resource-governor state from the agent.
    integrity: Mapped[dict] = mapped_column(JsonType, nullable=False, default=dict)
    resources: Mapped[dict] = mapped_column(JsonType, nullable=False, default=dict)


# Computed endpoint statuses exposed to the dashboard.
ENDPOINT_STATUS_ONLINE = "online"
ENDPOINT_STATUS_OFFLINE = "offline"
ENDPOINT_STATUS_REVOKED = "revoked"


def compute_endpoint_status(
    status: str,
    last_seen_at: datetime | None,
    offline_after_seconds: int,
    now: datetime,
) -> str:
    from tecxe_api.db.base import as_utc

    if status == "revoked":
        return ENDPOINT_STATUS_REVOKED
    last_seen = as_utc(last_seen_at)
    if last_seen is not None and (now - last_seen).total_seconds() <= offline_after_seconds:
        return ENDPOINT_STATUS_ONLINE
    return ENDPOINT_STATUS_OFFLINE
