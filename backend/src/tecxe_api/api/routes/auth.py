"""Authentication routes: login and current-user identity (Phase 06)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from tecxe_api.api.deps import client_ip, get_current_user, get_db
from tecxe_api.core.config import Settings
from tecxe_api.core.errors import RateLimitedError, UnauthorizedError
from tecxe_api.core.logging import get_logger
from tecxe_api.core.security import create_access_token, hash_password, verify_password
from tecxe_api.db.base import utcnow
from tecxe_api.models import User
from tecxe_api.schemas.auth import LoginRequest, TokenResponse, UserOut
from tecxe_api.services import identity as identity_service
from tecxe_api.services.audit import record_audit

router = APIRouter(prefix="/auth", tags=["auth"])
logger = get_logger(__name__)

# Verified against when the email does not exist so response timing does not leak account existence.
_DUMMY_HASH = hash_password("timing-equalizer-not-a-real-password")


@router.post("/login", response_model=TokenResponse)
def login(
    payload: LoginRequest,
    request: Request,
    db: Session = Depends(get_db),
) -> TokenResponse:
    settings: Settings = request.app.state.settings
    ip = client_ip(request)
    limiter = request.app.state.login_limiter
    throttle_key = ip or "unknown"
    if not limiter.allow(throttle_key):
        logger.warning("login rate limit exceeded", extra={"event": "login_rate_limited"})
        raise RateLimitedError("Too many login attempts. Try again later.")

    email = payload.email.strip().lower()
    user = db.scalar(select(User).where(User.email == email))
    stored_hash = user.password_hash if user is not None else _DUMMY_HASH
    password_ok = verify_password(payload.password, stored_hash)

    if user is None or not password_ok or not user.is_active:
        record_audit(
            db,
            actor_type="anonymous",
            actor_id=None,
            action="auth.login_failed",
            target_type="user",
            target_id=str(user.id) if user else None,
            ip_address=ip,
            details={"email": email},
            user_id=user.id if user else None,
        )
        db.commit()
        raise UnauthorizedError(
            "Invalid email or password.", details={"reason": "invalid_credentials"}
        )

    if user.mfa_enabled:
        if not payload.mfa_code:
            raise UnauthorizedError(
                "MFA code is required.",
                details={"reason": "mfa_required"},
            )
        if not identity_service.verify_mfa(user, payload.mfa_code):
            record_audit(
                db,
                actor_type="user",
                actor_id=str(user.id),
                action="auth.mfa_failed",
                target_type="user",
                target_id=str(user.id),
                ip_address=ip,
                user_id=user.id,
                tenant_id=user.tenant_id,
            )
            db.commit()
            raise UnauthorizedError("Invalid MFA code.", details={"reason": "invalid_mfa_code"})

    user.last_login_at = utcnow()
    record_audit(
        db,
        actor_type="user",
        actor_id=str(user.id),
        action="auth.login_succeeded",
        target_type="user",
        target_id=str(user.id),
        ip_address=ip,
        user_id=user.id,
    )
    db.commit()

    token, expires_in = create_access_token(settings, user_id=str(user.id), role=user.role)
    return TokenResponse(access_token=token, expires_in=expires_in, user=UserOut.model_validate(user))


@router.get("/me", response_model=UserOut)
def me(user: User = Depends(get_current_user)) -> UserOut:
    return UserOut.model_validate(user)
