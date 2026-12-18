"""Phase 70: scoped public API key management routes."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from tecxe_api.api.deps import client_ip, get_db, require_permission
from tecxe_api.models import ApiKey, User
from tecxe_api.schemas.enterprise import ApiKeyCreate
from tecxe_api.services import apikeys
from tecxe_api.services.tenancy import scoped, tenant_of

router = APIRouter(prefix="/api-keys", tags=["api-keys"])


def _key_out(row: ApiKey) -> dict:
    return {
        "id": str(row.id),
        "tenant_id": row.tenant_id,
        "name": row.name,
        "prefix": row.prefix,
        "scopes": row.scopes,
        "created_by_id": str(row.created_by_id) if row.created_by_id else None,
        "created_at": row.created_at.isoformat() if row.created_at else None,
        "expires_at": row.expires_at.isoformat() if row.expires_at else None,
        "revoked_at": row.revoked_at.isoformat() if row.revoked_at else None,
        "last_used_at": row.last_used_at.isoformat() if row.last_used_at else None,
    }


@router.get("")
def list_api_keys(
    actor: User = Depends(require_permission("apikeys:read")),
    db: Session = Depends(get_db),
) -> list[dict]:
    rows = db.scalars(
        scoped(select(ApiKey), ApiKey, tenant_of(actor)).order_by(ApiKey.created_at.desc())
    ).all()
    return [_key_out(r) for r in rows]


@router.post("", status_code=201)
def create_api_key(
    payload: ApiKeyCreate,
    request: Request,
    actor: User = Depends(require_permission("apikeys:write")),
    db: Session = Depends(get_db),
) -> dict:
    row, plaintext = apikeys.create_key(
        db,
        tenant_id=tenant_of(actor),
        actor=actor,
        name=payload.name,
        scopes=payload.scopes,
        expires_in_days=payload.expires_in_days,
        ip_address=client_ip(request),
    )
    out = _key_out(row)
    # Plaintext is returned exactly once and never stored or logged.
    out["key"] = plaintext
    return out


@router.delete("/{key_id}")
def revoke_api_key(
    key_id: uuid.UUID,
    request: Request,
    actor: User = Depends(require_permission("apikeys:write")),
    db: Session = Depends(get_db),
) -> dict:
    row = apikeys.key_for_tenant(db, key_id, tenant_of(actor))
    return _key_out(apikeys.revoke_key(db, key=row, actor=actor, ip_address=client_ip(request)))
