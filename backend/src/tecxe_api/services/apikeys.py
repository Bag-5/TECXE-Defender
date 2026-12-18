"""Phase 70: public REST API keys with scopes (stored as SHA-256 hashes)."""

from __future__ import annotations

import secrets
import uuid
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from tecxe_api.core.errors import BadRequestError, UnauthorizedError
from tecxe_api.core.security import hash_secret
from tecxe_api.db.base import as_utc, utcnow
from tecxe_api.models import ApiKey
from tecxe_api.services.audit import record_audit

API_KEY_PREFIX = "tecxe"
ALLOWED_SCOPES = (
    "alerts:read",
    "events:read",
    "incidents:read",
    "incidents:write",
    "hunt:run",
    "hunt:read",
    "hunting:read",
    "siem:read",
    "reports:read",
)

# API key scopes map onto the same permission names routes require for users.
SCOPE_PERMISSIONS: dict[str, tuple[str, ...]] = {
    "alerts:read": ("alerts:read",),
    "events:read": ("events:read",),
    "incidents:read": ("incidents:read",),
    "incidents:write": ("incidents:read", "incidents:write"),
    "hunt:run": ("hunting:read",),
    "hunt:read": ("hunting:read",),
    "hunting:read": ("hunting:read",),
    "siem:read": ("siem:read",),
    "reports:read": ("reports:read",),
}


def permissions_for_scopes(scopes: list[str] | tuple[str, ...]) -> frozenset[str]:
    granted: set[str] = set()
    for scope in scopes or ():
        granted.update(SCOPE_PERMISSIONS.get(str(scope), ()))
    return frozenset(granted)


def validate_scopes(scopes: list[str]) -> list[str]:
    if not isinstance(scopes, list) or not scopes or len(scopes) > len(ALLOWED_SCOPES):
        raise BadRequestError("At least one scope is required.", details={"allowed": list(ALLOWED_SCOPES)})
    clean = list(dict.fromkeys(str(s) for s in scopes))
    invalid = sorted(set(clean) - set(ALLOWED_SCOPES))
    if invalid:
        raise BadRequestError("Unsupported API key scopes.", details={"unsupported": invalid, "allowed": list(ALLOWED_SCOPES)})
    return clean


def create_key(
    db: Session, *, tenant_id: str, actor: Any, name: str, scopes: list[str],
    expires_in_days: int | None, ip_address: str | None,
) -> tuple[ApiKey, str]:
    name = name.strip()[:100]
    if not name:
        raise BadRequestError("API key name is required.")
    clean_scopes = validate_scopes(scopes)
    prefix = secrets.token_hex(8)  # 16 hex chars
    secret = secrets.token_urlsafe(32)
    plaintext = f"{API_KEY_PREFIX}_{prefix}.{secret}"
    expires_at = None
    if expires_in_days is not None:
        if not (1 <= expires_in_days <= 3650):
            raise BadRequestError("expires_in_days must be between 1 and 3650.")
        expires_at = utcnow() + timedelta(days=expires_in_days)
    row = ApiKey(
        tenant_id=tenant_id, name=name, prefix=f"{API_KEY_PREFIX}_{prefix}",
        key_hash=hash_secret(plaintext), scopes=clean_scopes,
        created_by_id=getattr(actor, "id", None), created_at=utcnow(), expires_at=expires_at,
    )
    db.add(row)
    db.flush()
    record_audit(
        db, actor_type="user", actor_id=str(getattr(actor, "id", "system")), action="apikey.created",
        target_type="api_key", target_id=str(row.id), ip_address=ip_address,
        details={"name": name, "scopes": clean_scopes}, user_id=getattr(actor, "id", None), tenant_id=tenant_id,
    )
    db.commit()
    db.refresh(row)
    return row, plaintext


def authenticate(db: Session, token: str) -> ApiKey:
    token = token.strip()
    if not token.startswith(f"{API_KEY_PREFIX}_") or "." not in token:
        raise UnauthorizedError("Invalid API key.", details={"reason": "invalid_api_key"})
    prefix, _, _ = token.partition(".")
    row = db.scalar(select(ApiKey).where(ApiKey.prefix == prefix))
    if row is None or hash_secret(token) != row.key_hash:
        raise UnauthorizedError("Invalid API key.", details={"reason": "invalid_api_key"})
    now = utcnow()
    if row.revoked_at is not None or (row.expires_at is not None and as_utc(row.expires_at) <= now):
        raise UnauthorizedError("API key is revoked or expired.", details={"reason": "expired_api_key"})
    row.last_used_at = now
    db.commit()
    return row


def revoke_key(
    db: Session, *, key: ApiKey, actor: Any, ip_address: str | None
) -> ApiKey:
    if key.revoked_at is None:
        key.revoked_at = utcnow()
        record_audit(
            db, actor_type="user", actor_id=str(getattr(actor, "id", "system")), action="apikey.revoked",
            target_type="api_key", target_id=str(key.id), ip_address=ip_address,
            user_id=getattr(actor, "id", None), tenant_id=key.tenant_id,
        )
        db.commit()
        db.refresh(key)
    return key


def key_for_tenant(db: Session, key_id: uuid.UUID, tenant_id: str) -> ApiKey:
    from tecxe_api.core.errors import NotFoundError

    row = db.get(ApiKey, key_id)
    if row is None or row.tenant_id != tenant_id:
        raise NotFoundError("API key was not found.")
    return row
