"""Phases 75-77: MFA, OIDC SSO, and SCIM 2.0 directory routes."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from tecxe_api.api.deps import client_ip, get_current_user, get_db, require_permission
from tecxe_api.core.errors import ForbiddenError, UnauthorizedError
from tecxe_api.core.logging import get_logger
from tecxe_api.core.security import create_access_token
from tecxe_api.models import SsoProvider, User
from tecxe_api.schemas.auth import TokenResponse, UserOut
from tecxe_api.schemas.enterprise import (
    MfaDisable,
    MfaEnrollConfirm,
    SsoProviderCreate,
    SsoProviderUpdate,
    SsoStartRequest,
)
from tecxe_api.services import identity
from tecxe_api.services.tenancy import tenant_of

logger = get_logger(__name__)

auth_router = APIRouter(prefix="/auth", tags=["auth"])
sso_router = APIRouter(prefix="/sso", tags=["sso"])
scim_router = APIRouter(prefix="/scim/v2", tags=["scim"])


# --- MFA ----------------------------------------------------------------------


@auth_router.get("/mfa/status")
def mfa_status(user: User = Depends(get_current_user)) -> dict:
    return {
        "mfa_enabled": user.mfa_enabled,
        "recovery_codes_remaining": len(user.mfa_recovery_hashes or []),
    }


@auth_router.post("/mfa/enroll/start")
def mfa_enroll_start(
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict:
    return identity.start_mfa_enrollment(db, user=user, ip_address=client_ip(request))


@auth_router.post("/mfa/enroll/confirm")
def mfa_enroll_confirm(
    payload: MfaEnrollConfirm,
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict:
    return identity.confirm_mfa_enrollment(
        db, user=user, code=payload.code, ip_address=client_ip(request)
    )


@auth_router.post("/mfa/disable")
def mfa_disable(
    payload: MfaDisable,
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict:
    updated = identity.disable_mfa(db, user=user, code=payload.code, ip_address=client_ip(request))
    return {"mfa_enabled": updated.mfa_enabled}


# --- SSO public flow ----------------------------------------------------------


@auth_router.get("/sso/providers")
def public_sso_providers(
    db: Session = Depends(get_db),
    tenant_id: str = "default",
) -> list[dict]:
    return identity.list_providers_public(db, tenant_id[:36])


@auth_router.post("/sso/start")
def sso_start(
    payload: SsoStartRequest,
    request: Request,
    db: Session = Depends(get_db),
) -> dict:
    return identity.start_sso(
        db,
        request.app.state.settings,
        provider_id=payload.provider_id,
        tenant_id=payload.tenant_id,
    )


@auth_router.get("/sso/callback")
def sso_callback(
    request: Request,
    state: str,
    code: str,
    db: Session = Depends(get_db),
) -> TokenResponse:
    settings = request.app.state.settings
    user = identity.complete_sso(db, settings, state=state, code=code, ip_address=client_ip(request))
    token, expires_in = create_access_token(settings, user_id=str(user.id), role=user.role)
    return TokenResponse(access_token=token, expires_in=expires_in, user=UserOut.model_validate(user))


# --- SSO admin ----------------------------------------------------------------


def _provider_out(row: SsoProvider) -> dict:
    return identity.provider_out(row)


@sso_router.get("/providers")
def list_sso_providers(
    actor: User = Depends(require_permission("sso:read")),
    db: Session = Depends(get_db),
) -> list[dict]:
    rows = db.scalars(
        select(SsoProvider)
        .where(SsoProvider.tenant_id == tenant_of(actor))
        .order_by(SsoProvider.name.asc())
    ).all()
    return [_provider_out(r) for r in rows]


@sso_router.post("/providers", status_code=201)
def create_sso_provider(
    payload: SsoProviderCreate,
    request: Request,
    actor: User = Depends(require_permission("sso:write")),
    db: Session = Depends(get_db),
) -> dict:
    row = identity.create_provider(
        db,
        tenant_id=tenant_of(actor),
        actor=actor,
        name=payload.name,
        issuer=payload.issuer,
        client_id=payload.client_id,
        client_secret=payload.client_secret,
        scopes=payload.scopes,
        ip_address=client_ip(request),
    )
    return _provider_out(row)


@sso_router.patch("/providers/{provider_id}")
def update_sso_provider(
    provider_id: uuid.UUID,
    payload: SsoProviderUpdate,
    request: Request,
    actor: User = Depends(require_permission("sso:write")),
    db: Session = Depends(get_db),
) -> dict:
    row = identity.provider_for_tenant(db, provider_id, tenant_of(actor))
    updated = identity.update_provider(
        db,
        row=row,
        actor=actor,
        issuer=payload.issuer,
        client_id=payload.client_id,
        client_secret=payload.client_secret,
        scopes=payload.scopes,
        enabled=payload.enabled,
        ip_address=client_ip(request),
    )
    return _provider_out(updated)


# --- SCIM 2.0 -----------------------------------------------------------------


def _scim_tenant(request: Request, db: Session) -> str:
    settings = request.app.state.settings
    header = request.headers.get("authorization") or ""
    scheme, _, token = header.partition(" ")
    if scheme.lower() != "bearer" or not identity.verify_scim_token(settings, token.strip()):
        raise UnauthorizedError("SCIM bearer token is invalid.", details={"reason": "invalid_scim_token"})
    return settings.scim_tenant_id or "default"


def _scim_response(payload: dict, status_code: int = 200) -> JSONResponse:
    return JSONResponse(
        content=payload,
        status_code=status_code,
        media_type="application/scim+json",
    )


@scim_router.get("/Users")
def scim_list(
    request: Request,
    db: Session = Depends(get_db),
    filter: str | None = None,
    startIndex: int = 1,
    count: int = 100,
) -> JSONResponse:
    tenant_id = _scim_tenant(request, db)
    return _scim_response(
        identity.scim_list_users(db, tenant_id, filter_text=filter, start_index=startIndex, count=count)
    )


@scim_router.post("/Users")
def scim_create(request: Request, payload: dict, db: Session = Depends(get_db)) -> JSONResponse:
    tenant_id = _scim_tenant(request, db)
    user, created = identity.scim_create_user(
        db, tenant_id, payload, ip_address=client_ip(request)
    )
    return _scim_response(user, status_code=201 if created else 200)


@scim_router.get("/Users/{user_id}")
def scim_get(request: Request, user_id: uuid.UUID, db: Session = Depends(get_db)) -> JSONResponse:
    tenant_id = _scim_tenant(request, db)
    row = identity.scim_get_user(db, tenant_id, user_id)
    return _scim_response(identity._scim_user(row))


@scim_router.put("/Users/{user_id}")
def scim_update(
    request: Request, user_id: uuid.UUID, payload: dict, db: Session = Depends(get_db)
) -> JSONResponse:
    tenant_id = _scim_tenant(request, db)
    return _scim_response(
        identity.scim_update_user(db, tenant_id, user_id, payload, ip_address=client_ip(request))
    )


@scim_router.patch("/Users/{user_id}")
def scim_patch(
    request: Request, user_id: uuid.UUID, payload: dict, db: Session = Depends(get_db)
) -> JSONResponse:
    tenant_id = _scim_tenant(request, db)
    return _scim_response(
        identity.scim_patch_user(db, tenant_id, user_id, payload, ip_address=client_ip(request))
    )


@scim_router.delete("/Users/{user_id}")
def scim_delete(request: Request, user_id: uuid.UUID, db: Session = Depends(get_db)) -> JSONResponse:
    tenant_id = _scim_tenant(request, db)
    identity.scim_delete_user(db, tenant_id, user_id, ip_address=client_ip(request))
    return JSONResponse(content=None, status_code=204)
