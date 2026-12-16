"""Shared FastAPI dependencies: database session, current user, permissions, agent auth."""

from __future__ import annotations

import uuid
from collections.abc import Callable, Iterator

from fastapi import Depends, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.orm import Session

from tecxe_api.core.config import Settings
from tecxe_api.core.errors import ForbiddenError, ServiceUnavailableError, UnauthorizedError
from tecxe_api.core.security import decode_access_token, role_has_permission, verify_secret
from tecxe_api.models import AgentCredential, Endpoint, User

_bearer = HTTPBearer(auto_error=False)

_UNAUTHORIZED_HEADERS = {"WWW-Authenticate": "Bearer"}


def get_settings_dep(request: Request) -> Settings:
    return request.app.state.settings


def get_db(request: Request) -> Iterator[Session]:
    session_factory = getattr(request.app.state, "session_factory", None)
    if session_factory is None:
        raise ServiceUnavailableError("Database is not configured.")
    session: Session = session_factory()
    try:
        yield session
    finally:
        session.close()


def client_ip(request: Request) -> str | None:
    client = request.client
    return client.host if client else None


def get_current_user(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer),
    db: Session = Depends(get_db),
) -> User:
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise UnauthorizedError(
            "Authentication is required.", details={"reason": "missing_token"}
        )
    payload = decode_access_token(request.app.state.settings, credentials.credentials)
    if payload is None:
        raise UnauthorizedError(
            "Invalid or expired access token.", details={"reason": "invalid_token"}
        )
    try:
        user_id = payload["sub"]
        user = db.get(User, uuid.UUID(user_id))
    except (ValueError, TypeError):
        user = None
    if user is None or not user.is_active:
        raise UnauthorizedError(
            "Invalid or expired access token.", details={"reason": "inactive_user"}
        )
    return user


def require_permission(permission: str) -> Callable[[User], User]:
    def dependency(user: User = Depends(get_current_user)) -> User:
        if not role_has_permission(user.role, permission):
            raise ForbiddenError(details={"required_permission": permission})
        return user

    return dependency


def parse_agent_authorization(header_value: str | None) -> tuple[str, str] | None:
    """Extract (endpoint_id, secret) from `Bearer <endpoint_id>.<secret>`."""
    if not header_value:
        return None
    scheme, _, value = header_value.partition(" ")
    if scheme.lower() != "bearer" or not value:
        return None
    endpoint_id, dot, secret = value.partition(".")
    if not dot or not endpoint_id or not secret:
        return None
    return endpoint_id.strip(), secret.strip()


def get_agent_endpoint(
    request: Request,
    db: Session = Depends(get_db),
) -> Endpoint:
    """Authenticate an agent request. Identity comes only from the credential."""
    parsed = parse_agent_authorization(request.headers.get("authorization"))
    invalid = UnauthorizedError(
        "Endpoint authentication failed.", details={"reason": "invalid_agent_credential"}
    )
    if parsed is None:
        raise invalid
    endpoint_id_text, secret = parsed
    try:
        endpoint_uuid = uuid.UUID(endpoint_id_text)
    except (ValueError, TypeError):
        raise invalid from None

    endpoint = db.get(Endpoint, endpoint_uuid)
    if endpoint is None or endpoint.status != "active":
        raise invalid

    credential = db.scalar(
        select(AgentCredential).where(
            AgentCredential.endpoint_id == endpoint.id,
            AgentCredential.revoked_at.is_(None),
        )
    )
    if credential is None or not verify_secret(secret, credential.secret_hash):
        raise invalid

    return endpoint
