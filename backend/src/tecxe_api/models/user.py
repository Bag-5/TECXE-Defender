"""User and role model (Phase 06)."""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import Boolean, String
from sqlalchemy.orm import Mapped, mapped_column

from tecxe_api.db.base import Base, JsonType, UtcDateTime, utcnow


class User(Base):
    __tablename__ = "users"

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    email: Mapped[str] = mapped_column(String(320), unique=True, nullable=False, index=True)
    full_name: Mapped[str] = mapped_column(String(200), nullable=False, default="")
    password_hash: Mapped[str] = mapped_column(String(512), nullable=False)
    role: Mapped[str] = mapped_column(String(32), nullable=False, default="viewer")
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at: Mapped[datetime] = mapped_column(UtcDateTime, nullable=False, default=utcnow)
    last_login_at: Mapped[datetime | None] = mapped_column(UtcDateTime, nullable=True)
    # Phases 75/76/78: tenant scope, platform administration, MFA and SSO identity.
    tenant_id: Mapped[str] = mapped_column(String(36), nullable=False, default="default", index=True)
    is_platform_admin: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    mfa_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    mfa_totp_secret: Mapped[str | None] = mapped_column(String(128), nullable=True)
    mfa_recovery_hashes: Mapped[list] = mapped_column(JsonType, nullable=False, default=list)
    sso_provider: Mapped[str | None] = mapped_column(String(64), nullable=True)
    sso_subject: Mapped[str | None] = mapped_column(String(300), nullable=True)
