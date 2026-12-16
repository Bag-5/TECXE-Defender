"""Administrator enrollment-token routes (Phase 09)."""

from __future__ import annotations

import uuid
from datetime import timedelta

from fastapi import APIRouter, Depends, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from tecxe_api.api.deps import client_ip, get_db, require_permission
from tecxe_api.core.config import Settings
from tecxe_api.core.errors import BadRequestError, NotFoundError
from tecxe_api.core.security import generate_token, hash_secret
from tecxe_api.db.base import utcnow
from tecxe_api.models import EnrollmentToken, User
from tecxe_api.schemas.enrollment import (
    EnrollmentTokenCreate,
    EnrollmentTokenCreated,
    EnrollmentTokenOut,
)
from tecxe_api.services.audit import record_audit

router = APIRouter(prefix="/enrollment-tokens", tags=["enrollment"])


@router.post("", response_model=EnrollmentTokenCreated, status_code=201)
def create_enrollment_token(
    payload: EnrollmentTokenCreate,
    request: Request,
    actor: User = Depends(require_permission("enrollment:write")),
    db: Session = Depends(get_db),
) -> EnrollmentTokenCreated:
    settings: Settings = request.app.state.settings
    ttl = payload.ttl_seconds or settings.enrollment_token_ttl_seconds
    token = generate_token(32)
    now = utcnow()
    record = EnrollmentToken(
        token_hash=hash_secret(token),
        label=payload.label.strip(),
        created_by_id=actor.id,
        created_at=now,
        expires_at=now + timedelta(seconds=ttl),
    )
    db.add(record)
    db.flush()
    record_audit(
        db,
        actor_type="user",
        actor_id=str(actor.id),
        action="enrollment_token.created",
        target_type="enrollment_token",
        target_id=str(record.id),
        ip_address=client_ip(request),
        details={"label": record.label, "ttl_seconds": ttl},
        user_id=actor.id,
    )
    db.commit()
    # Plaintext token is returned exactly once and never stored.
    return EnrollmentTokenCreated(
        id=record.id, token=token, label=record.label, expires_at=record.expires_at
    )


@router.get("", response_model=list[EnrollmentTokenOut])
def list_enrollment_tokens(
    _: User = Depends(require_permission("enrollment:write")),
    db: Session = Depends(get_db),
) -> list[EnrollmentTokenOut]:
    tokens = db.scalars(
        select(EnrollmentToken).order_by(EnrollmentToken.created_at.desc()).limit(200)
    ).all()
    return [EnrollmentTokenOut.model_validate(token) for token in tokens]


@router.delete("/{token_id}", response_model=EnrollmentTokenOut)
def revoke_enrollment_token(
    token_id: uuid.UUID,
    request: Request,
    actor: User = Depends(require_permission("enrollment:write")),
    db: Session = Depends(get_db),
) -> EnrollmentTokenOut:
    token = db.get(EnrollmentToken, token_id)
    if token is None:
        raise NotFoundError("Enrollment token was not found.")
    if token.used_at is not None:
        raise BadRequestError("Enrollment token has already been used.")
    if token.revoked_at is None:
        token.revoked_at = utcnow()
        record_audit(
            db,
            actor_type="user",
            actor_id=str(actor.id),
            action="enrollment_token.revoked",
            target_type="enrollment_token",
            target_id=str(token.id),
            ip_address=client_ip(request),
            user_id=actor.id,
        )
        db.commit()
        db.refresh(token)
    return EnrollmentTokenOut.model_validate(token)
