"""Administrator user-management routes (Phase 06)."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Request
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from tecxe_api.api.deps import client_ip, get_db, require_permission
from tecxe_api.core.errors import BadRequestError, ConflictError, NotFoundError
from tecxe_api.core.security import hash_password
from tecxe_api.models import User
from tecxe_api.schemas.auth import UserCreate, UserOut, UserUpdate
from tecxe_api.services.audit import record_audit

router = APIRouter(prefix="/users", tags=["users"])


@router.get("", response_model=list[UserOut])
def list_users(
    _: User = Depends(require_permission("users:read")),
    db: Session = Depends(get_db),
) -> list[UserOut]:
    users = db.scalars(select(User).order_by(User.created_at.asc())).all()
    return [UserOut.model_validate(user) for user in users]


@router.post("", response_model=UserOut, status_code=201)
def create_user(
    payload: UserCreate,
    request: Request,
    actor: User = Depends(require_permission("users:write")),
    db: Session = Depends(get_db),
) -> UserOut:
    email = payload.email.strip().lower()
    if db.scalar(select(User).where(User.email == email)) is not None:
        raise ConflictError("A user with this email already exists.")

    user = User(
        email=email,
        full_name=payload.full_name,
        password_hash=hash_password(payload.password),
        role=payload.role,
        is_active=True,
    )
    db.add(user)
    db.flush()
    record_audit(
        db,
        actor_type="user",
        actor_id=str(actor.id),
        action="user.created",
        target_type="user",
        target_id=str(user.id),
        ip_address=client_ip(request),
        details={"email": user.email, "role": user.role},
        user_id=actor.id,
    )
    db.commit()
    db.refresh(user)
    return UserOut.model_validate(user)


@router.patch("/{user_id}", response_model=UserOut)
def update_user(
    user_id: uuid.UUID,
    payload: UserUpdate,
    request: Request,
    actor: User = Depends(require_permission("users:write")),
    db: Session = Depends(get_db),
) -> UserOut:
    user = db.get(User, user_id)
    if user is None:
        raise NotFoundError("User was not found.")

    changes: dict[str, object] = {}

    if payload.full_name is not None:
        user.full_name = payload.full_name.strip()
        changes["full_name"] = user.full_name
    if payload.password is not None:
        user.password_hash = hash_password(payload.password)
        changes["password"] = "updated"
    if payload.role is not None and payload.role != user.role:
        if user.id == actor.id and payload.role != "admin":
            raise BadRequestError("Administrators cannot change their own role.")
        if user.role == "admin" and payload.role != "admin":
            _ensure_not_last_admin(db, user)
        user.role = payload.role
        changes["role"] = payload.role
    if payload.is_active is not None and payload.is_active != user.is_active:
        if user.id == actor.id and not payload.is_active:
            raise BadRequestError("Administrators cannot deactivate their own account.")
        if user.role == "admin" and not payload.is_active:
            _ensure_not_last_admin(db, user)
        user.is_active = payload.is_active
        changes["is_active"] = payload.is_active

    if changes:
        record_audit(
            db,
            actor_type="user",
            actor_id=str(actor.id),
            action="user.updated",
            target_type="user",
            target_id=str(user.id),
            ip_address=client_ip(request),
            details={"changes": changes},
            user_id=actor.id,
        )
    db.commit()
    db.refresh(user)
    return UserOut.model_validate(user)


def _ensure_not_last_admin(db: Session, user: User) -> None:
    active_admins = db.scalar(
        select(func.count())
        .select_from(User)
        .where(User.role == "admin", User.is_active.is_(True), User.id != user.id)
    )
    if not active_admins:
        raise BadRequestError("At least one active administrator must remain.")
