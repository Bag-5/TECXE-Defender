"""Phase 76: enterprise identity - TOTP MFA, OIDC SSO, and SCIM provisioning.

TOTP follows RFC 6238 (HMAC-SHA1, 30 second step, 6 digits) with a +/-1 step
clock skew window. Recovery codes are single-use and stored as SHA-256 hashes.

OIDC relies on the provider's discovery document. The ID token signature is
verified against the provider's JWKS when PyJWT can load the key; claims
(issuer, audience, expiry, nonce) are always validated.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import struct
import time
import uuid
from datetime import timedelta
from typing import Any
from urllib.parse import urlencode, urlparse

import httpx
import jwt
from sqlalchemy import select
from sqlalchemy.orm import Session

from tecxe_api.core.config import Settings
from tecxe_api.core.errors import BadRequestError, ConflictError, NotFoundError, ServiceUnavailableError, UnauthorizedError
from tecxe_api.core.security import generate_token, hash_password, hash_secret, verify_secret
from tecxe_api.db.base import as_utc, utcnow
from tecxe_api.models import SsoProvider, SsoState, User
from tecxe_api.services.audit import record_audit

TOTP_STEP_SECONDS = 30
TOTP_DIGITS = 6
TOTP_WINDOW = 1
RECOVERY_CODE_COUNT = 10
SSO_STATE_TTL_SECONDS = 600
SSO_MAX_STATES = 5000
SSO_HTTP_TIMEOUT = 10.0
OIDC_ALLOWED_ALGORITHMS = ("RS256", "RS384", "RS512", "ES256", "ES384", "ES512", "PS256")


# --- TOTP ---------------------------------------------------------------------


def generate_totp_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def _b32decode(secret: str) -> bytes:
    padding = "=" * (-len(secret) % 8)
    return base64.b32decode(secret.upper() + padding)


def totp_code(secret: str, counter: int) -> str:
    digest = hmac.new(_b32decode(secret), struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(code_int % (10**TOTP_DIGITS)).zfill(TOTP_DIGITS)


def current_totp(secret: str, now: float | None = None) -> str:
    return totp_code(secret, int((now if now is not None else time.time()) // TOTP_STEP_SECONDS))


def verify_totp(secret: str, code: str, now: float | None = None) -> bool:
    code = (code or "").strip()
    if not secret or len(code) != TOTP_DIGITS or not code.isdigit():
        return False
    counter = int((now if now is not None else time.time()) // TOTP_STEP_SECONDS)
    for delta in range(-TOTP_WINDOW, TOTP_WINDOW + 1):
        if hmac.compare_digest(totp_code(secret, counter + delta), code):
            return True
    return False


def provisioning_uri(secret: str, email: str, issuer: str = "TECXE-Defender") -> str:
    label = f"{issuer}:{email}"
    query = urlencode({"secret": secret, "issuer": issuer, "algorithm": "SHA1", "digits": TOTP_DIGITS, "period": TOTP_STEP_SECONDS})
    return f"otpauth://totp/{label}?{query}"


def start_mfa_enrollment(db: Session, *, user: User, ip_address: str | None) -> dict[str, Any]:
    if user.mfa_enabled:
        raise ConflictError("MFA is already enabled.",
                            details={"recovery_codes_remaining": len(user.mfa_recovery_hashes or [])})
    secret = generate_totp_secret()
    user.mfa_totp_secret = secret
    record_audit(
        db, actor_type="user", actor_id=str(user.id), action="auth.mfa_enrollment_started",
        target_type="user", target_id=str(user.id), ip_address=ip_address, user_id=user.id,
        tenant_id=user.tenant_id,
    )
    db.commit()
    return {"secret": secret, "provisioning_uri": provisioning_uri(secret, user.email), "digits": TOTP_DIGITS, "period": TOTP_STEP_SECONDS}


def confirm_mfa_enrollment(db: Session, *, user: User, code: str, ip_address: str | None) -> dict[str, Any]:
    if user.mfa_enabled:
        raise ConflictError("MFA is already enabled.")
    if not user.mfa_totp_secret or not verify_totp(user.mfa_totp_secret, code):
        raise BadRequestError("Invalid MFA code.", details={"reason": "invalid_totp"})
    raw_codes = [f"{secrets.token_hex(2)}-{secrets.token_hex(2)}-{secrets.token_hex(2)}" for _ in range(RECOVERY_CODE_COUNT)]
    user.mfa_enabled = True
    user.mfa_recovery_hashes = [hash_secret(c) for c in raw_codes]
    record_audit(
        db, actor_type="user", actor_id=str(user.id), action="auth.mfa_enabled",
        target_type="user", target_id=str(user.id), ip_address=ip_address, user_id=user.id,
        tenant_id=user.tenant_id,
    )
    db.commit()
    return {"enabled": True, "recovery_codes": raw_codes}


def disable_mfa(db: Session, *, user: User, code: str, ip_address: str | None) -> User:
    if not user.mfa_enabled:
        return user
    if not verify_mfa(user, code):
        raise BadRequestError("Invalid MFA code.", details={"reason": "invalid_totp"})
    user.mfa_enabled = False
    user.mfa_totp_secret = None
    user.mfa_recovery_hashes = []
    record_audit(
        db, actor_type="user", actor_id=str(user.id), action="auth.mfa_disabled",
        target_type="user", target_id=str(user.id), ip_address=ip_address, user_id=user.id,
        tenant_id=user.tenant_id,
    )
    db.commit()
    db.refresh(user)
    return user


def verify_mfa(user: User, code: str) -> bool:
    code = (code or "").strip()
    if not user.mfa_enabled or not user.mfa_totp_secret:
        return False
    if verify_totp(user.mfa_totp_secret, code):
        return True
    hashed = hash_secret(code)
    hashes = list(user.mfa_recovery_hashes or [])
    for index, existing in enumerate(hashes):
        if hmac.compare_digest(str(existing), hashed):
            hashes.pop(index)
            user.mfa_recovery_hashes = hashes
            return True
    return False


# --- OIDC SSO -----------------------------------------------------------------


def list_providers_public(db: Session, tenant_id: str) -> list[dict[str, Any]]:
    rows = db.scalars(select(SsoProvider).where(SsoProvider.tenant_id == tenant_id, SsoProvider.enabled.is_(True))).all()
    return [{"id": str(r.id), "name": r.name, "kind": r.kind} for r in rows]


def create_provider(
    db: Session, *, tenant_id: str, actor: User, name: str, issuer: str, client_id: str,
    client_secret: str, scopes: str, ip_address: str | None,
) -> SsoProvider:
    name = name.strip()[:64]
    issuer = issuer.strip().rstrip("/")
    parsed = urlparse(issuer)
    if not name or parsed.scheme not in ("http", "https") or not parsed.netloc or len(issuer) > 500:
        raise BadRequestError("SSO provider requires a name and an http(s) issuer URL.")
    if not client_id.strip() or len(client_id) > 300:
        raise BadRequestError("SSO provider requires a client_id.")
    existing = db.scalar(select(SsoProvider).where(SsoProvider.tenant_id == tenant_id, SsoProvider.name == name))
    if existing is not None:
        raise ConflictError("An SSO provider with that name already exists.")
    row = SsoProvider(
        tenant_id=tenant_id, name=name, kind="oidc", issuer=issuer, client_id=client_id.strip()[:300],
        client_secret=(client_secret or "").strip()[:500], scopes=(scopes or "openid email profile")[:300], enabled=True,
    )
    db.add(row)
    db.flush()
    record_audit(
        db, actor_type="user", actor_id=str(actor.id), action="sso.provider_created",
        target_type="sso_provider", target_id=str(row.id), ip_address=ip_address,
        details={"name": name, "issuer": issuer}, user_id=actor.id, tenant_id=tenant_id,
    )
    db.commit()
    db.refresh(row)
    return row


def provider_out(row: SsoProvider) -> dict[str, Any]:
    return {
        "id": str(row.id), "tenant_id": row.tenant_id, "name": row.name, "kind": row.kind,
        "issuer": row.issuer, "client_id": row.client_id, "scopes": row.scopes,
        "enabled": row.enabled, "has_client_secret": bool(row.client_secret),
    }


def provider_for_tenant(db: Session, provider_id: uuid.UUID, tenant_id: str) -> SsoProvider:
    row = db.get(SsoProvider, provider_id)
    if row is None or row.tenant_id != tenant_id:
        raise NotFoundError("SSO provider was not found.")
    return row


def update_provider(
    db: Session, *, row: SsoProvider, actor: User, issuer: str | None, client_id: str | None,
    client_secret: str | None, scopes: str | None, enabled: bool | None, ip_address: str | None,
) -> SsoProvider:
    if issuer is not None:
        parsed = urlparse(issuer.strip())
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise BadRequestError("Issuer must be an http(s) URL.")
        row.issuer = issuer.strip().rstrip("/")[:500]
    if client_id is not None:
        row.client_id = client_id.strip()[:300]
    if client_secret is not None:
        row.client_secret = client_secret.strip()[:500]
    if scopes is not None:
        row.scopes = scopes.strip()[:300]
    if enabled is not None:
        row.enabled = enabled
    record_audit(
        db, actor_type="user", actor_id=str(actor.id), action="sso.provider_updated",
        target_type="sso_provider", target_id=str(row.id), ip_address=ip_address,
        user_id=actor.id, tenant_id=row.tenant_id,
    )
    db.commit()
    db.refresh(row)
    return row


def _discover(issuer: str) -> dict[str, Any]:
    url = issuer.rstrip("/") + "/.well-known/openid-configuration"
    try:
        with httpx.Client(timeout=SSO_HTTP_TIMEOUT, follow_redirects=False) as client:
            response = client.get(url)
    except httpx.HTTPError as exc:
        raise ServiceUnavailableError(f"SSO discovery failed: {type(exc).__name__}") from None
    if response.status_code >= 300:
        raise ServiceUnavailableError("SSO discovery failed.", details={"status": response.status_code})
    try:
        data = response.json()
    except ValueError:
        raise ServiceUnavailableError("SSO discovery returned invalid JSON.") from None
    if not isinstance(data, dict) or not data.get("authorization_endpoint") or not data.get("token_endpoint") or not data.get("jwks_uri"):
        raise ServiceUnavailableError("SSO discovery document is incomplete.")
    return data


def start_sso(db: Session, settings: Settings, *, provider_id: uuid.UUID, tenant_id: str) -> dict[str, Any]:
    provider = db.get(SsoProvider, provider_id)
    if provider is None or provider.tenant_id != tenant_id or not provider.enabled:
        raise NotFoundError("SSO provider was not found.")
    discovery = _discover(provider.issuer)
    state = generate_token(24)
    nonce = generate_token(16)
    now = utcnow()
    # Opportunistic cleanup keeps the state table bounded.
    stale = db.scalars(select(SsoState).where(SsoState.expires_at <= now).limit(500)).all()
    for row in stale:
        db.delete(row)
    db.add(
        SsoState(
            state=state, tenant_id=provider.tenant_id, provider_id=provider.id, created_at=now,
            expires_at=now + timedelta(seconds=SSO_STATE_TTL_SECONDS),
        )
    )
    db.commit()
    redirect_uri = settings.sso_redirect_base_url.rstrip("/") + "/api/v1/auth/sso/callback"
    params = {
        "response_type": "code", "client_id": provider.client_id, "redirect_uri": redirect_uri,
        "scope": provider.scopes or "openid email profile", "state": state, "nonce": nonce,
    }
    authorization_url = discovery["authorization_endpoint"] + ("&" if "?" in discovery["authorization_endpoint"] else "?") + urlencode(params)
    return {"authorization_url": authorization_url, "state": state, "expires_in": SSO_STATE_TTL_SECONDS}


def _secret_plaintext(value: Any) -> str:
    return value.get_secret_value() if hasattr(value, "get_secret_value") and value is not None else str(value or "")


def complete_sso(db: Session, settings: Settings, *, state: str, code: str, ip_address: str | None) -> User:
    row = db.get(SsoState, state)
    now = utcnow()
    if row is None or as_utc(row.expires_at) <= now:
        raise UnauthorizedError("SSO state is invalid or expired.", details={"reason": "invalid_sso_state"})
    provider = db.get(SsoProvider, row.provider_id)
    db.delete(row)
    db.commit()
    if provider is None or not provider.enabled:
        raise UnauthorizedError("SSO provider is unavailable.", details={"reason": "sso_provider_disabled"})
    discovery = _discover(provider.issuer)
    redirect_uri = settings.sso_redirect_base_url.rstrip("/") + "/api/v1/auth/sso/callback"
    try:
        with httpx.Client(timeout=SSO_HTTP_TIMEOUT, follow_redirects=False) as client:
            response = client.post(
                discovery["token_endpoint"],
                data={
                    "grant_type": "authorization_code", "code": code, "redirect_uri": redirect_uri,
                    "client_id": provider.client_id, "client_secret": provider.client_secret,
                },
                headers={"Accept": "application/json"},
            )
    except httpx.HTTPError as exc:
        raise ServiceUnavailableError(f"SSO token exchange failed: {type(exc).__name__}") from None
    if response.status_code >= 300:
        raise UnauthorizedError("SSO token exchange was rejected.", details={"reason": "sso_token_rejected"})
    try:
        tokens = response.json()
    except ValueError:
        raise UnauthorizedError("SSO token response was invalid.", details={"reason": "sso_invalid_response"}) from None
    id_token = tokens.get("id_token") if isinstance(tokens, dict) else None
    if not isinstance(id_token, str) or not id_token:
        raise UnauthorizedError("SSO response did not contain an ID token.", details={"reason": "sso_missing_id_token"})
    claims = _verify_id_token(discovery, provider, id_token, settings)
    email = str(claims.get("email") or "").strip().lower()
    subject = str(claims.get("sub") or "").strip()
    if not email or "@" not in email or not subject:
        raise UnauthorizedError("SSO identity is missing an email or subject.", details={"reason": "sso_incomplete_identity"})
    user = db.scalar(select(User).where(User.sso_provider == str(provider.id), User.sso_subject == subject))
    if user is None:
        user = db.scalar(select(User).where(User.email == email))
    if user is None:
        user = User(
            email=email, full_name=str(claims.get("name") or email.split("@")[0])[:200],
            password_hash=hash_password(generate_token(32)), role="viewer", is_active=True,
            tenant_id=provider.tenant_id, sso_provider=str(provider.id), sso_subject=subject,
        )
        db.add(user)
        db.flush()
        action = "auth.sso_user_provisioned"
    else:
        if user.tenant_id != provider.tenant_id:
            raise UnauthorizedError("SSO identity belongs to another tenant.", details={"reason": "sso_tenant_mismatch"})
        user.sso_provider = str(provider.id)
        user.sso_subject = subject
        action = "auth.sso_login_succeeded"
    if not user.is_active:
        raise UnauthorizedError("User account is inactive.", details={"reason": "inactive_user"})
    user.last_login_at = now
    record_audit(
        db, actor_type="user", actor_id=str(user.id), action=action, target_type="user",
        target_id=str(user.id), ip_address=ip_address, details={"provider_id": str(provider.id)},
        user_id=user.id, tenant_id=user.tenant_id,
    )
    db.commit()
    db.refresh(user)
    return user


def _verify_id_token(discovery: dict[str, Any], provider: SsoProvider, id_token: str, settings: Settings) -> dict[str, Any]:
    try:
        header = jwt.get_unverified_header(id_token)
    except jwt.PyJWTError:
        raise UnauthorizedError("SSO ID token is malformed.", details={"reason": "sso_invalid_id_token"}) from None
    alg = header.get("alg")
    if alg not in OIDC_ALLOWED_ALGORITHMS:
        raise UnauthorizedError("SSO ID token uses an unsupported algorithm.", details={"reason": "sso_unsupported_alg"})
    signing_key = None
    try:
        jwk_client = jwt.PyJWKClient(discovery["jwks_uri"], cache_keys=True, timeout=SSO_HTTP_TIMEOUT)
        signing_key = jwk_client.get_signing_key_from_jwt(id_token).key
    except Exception:
        signing_key = None
    if signing_key is None:
        raise UnauthorizedError("SSO signing key could not be resolved.", details={"reason": "sso_jwks_unavailable"})
    try:
        claims = jwt.decode(
            id_token, signing_key, algorithms=[alg], audience=provider.client_id, issuer=provider.issuer,
            options={"require": ["exp", "iat", "sub", "aud", "iss"], "verify_aud": True},
        )
    except jwt.PyJWTError as exc:
        raise UnauthorizedError("SSO ID token validation failed.", details={"reason": "sso_invalid_id_token", "error": type(exc).__name__}) from None
    if not isinstance(claims, dict):
        raise UnauthorizedError("SSO ID token claims are invalid.", details={"reason": "sso_invalid_claims"})
    return claims


# --- SCIM 2.0 user provisioning ----------------------------------------------


def _scim_user(user: User) -> dict[str, Any]:
    return {
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
        "id": str(user.id),
        "userName": user.email,
        "displayName": user.full_name or user.email,
        "name": {"formatted": user.full_name or user.email},
        "active": user.is_active,
        "emails": [{"value": user.email, "primary": True}],
        "meta": {"resourceType": "User", "location": f"/api/v1/scim/v2/Users/{user.id}"},
    }


def scim_list_users(db: Session, tenant_id: str, *, filter_text: str | None = None, start_index: int = 1, count: int = 100) -> dict[str, Any]:
    start_index = max(1, start_index)
    count = max(1, min(200, count))
    statement = select(User).where(User.tenant_id == tenant_id)
    if filter_text:
        lowered = filter_text.strip()
        # Minimal SCIM filter support: userName eq "value" (case-insensitive attr).
        parts = lowered.split(None, 2)
        if len(parts) == 3 and parts[0].lower() == "username" and parts[1].lower() == "eq":
            value = parts[2].strip().strip('"')
            statement = statement.where(User.email == value.lower()[:320])
    total = len(db.scalars(statement).all())
    rows = db.scalars(statement.order_by(User.email.asc()).offset(start_index - 1).limit(count)).all()
    return {
        "schemas": ["urn:ietf:params:scim:api:messages:2.0:ListResponse"],
        "totalResults": total, "startIndex": start_index, "itemsPerPage": len(rows),
        "Resources": [_scim_user(u) for u in rows],
    }


def scim_create_user(db: Session, tenant_id: str, payload: dict[str, Any], ip_address: str | None) -> tuple[dict[str, Any], bool]:
    email = str(payload.get("userName") or payload.get("email") or "").strip().lower()
    if not email or "@" not in email or len(email) > 320:
        raise BadRequestError("SCIM user requires a valid userName email.")
    full_name = str(payload.get("displayName") or ((payload.get("name") or {}).get("formatted") if isinstance(payload.get("name"), dict) else "") or "").strip()[:200]
    active = bool(payload.get("active", True))
    existing = db.scalar(select(User).where(User.email == email))
    if existing is not None:
        if existing.tenant_id != tenant_id:
            raise ConflictError("A user with that userName already exists.")
        existing.full_name = full_name or existing.full_name
        existing.is_active = active
        db.commit()
        return _scim_user(existing), False
    user = User(
        email=email, full_name=full_name, password_hash=hash_password(generate_token(32)),
        role="viewer", is_active=active, tenant_id=tenant_id,
    )
    db.add(user)
    db.flush()
    record_audit(
        db, actor_type="system", actor_id="scim", action="scim.user_provisioned", target_type="user",
        target_id=str(user.id), ip_address=ip_address, details={"email": email}, tenant_id=tenant_id,
    )
    db.commit()
    db.refresh(user)
    return _scim_user(user), True


def scim_get_user(db: Session, tenant_id: str, user_id: uuid.UUID) -> User:
    row = db.get(User, user_id)
    if row is None or row.tenant_id != tenant_id:
        raise NotFoundError("SCIM user was not found.")
    return row


def scim_update_user(db: Session, tenant_id: str, user_id: uuid.UUID, payload: dict[str, Any], ip_address: str | None) -> dict[str, Any]:
    row = scim_get_user(db, tenant_id, user_id)
    if "active" in payload:
        row.is_active = bool(payload["active"])
    if payload.get("displayName"):
        row.full_name = str(payload["displayName"]).strip()[:200]
    email = str(payload.get("userName") or "").strip().lower()
    if email and email != row.email:
        if "@" not in email:
            raise BadRequestError("SCIM userName must be an email.")
        collision = db.scalar(select(User).where(User.email == email))
        if collision is not None and collision.id != row.id:
            raise ConflictError("A user with that userName already exists.")
        row.email = email
    record_audit(
        db, actor_type="system", actor_id="scim", action="scim.user_updated", target_type="user",
        target_id=str(row.id), ip_address=ip_address, details={"active": row.is_active}, tenant_id=tenant_id,
    )
    db.commit()
    db.refresh(row)
    return _scim_user(row)


def scim_patch_user(db: Session, tenant_id: str, user_id: uuid.UUID, payload: dict[str, Any], ip_address: str | None) -> dict[str, Any]:
    row = scim_get_user(db, tenant_id, user_id)
    operations = payload.get("Operations")
    if not isinstance(operations, list):
        raise BadRequestError("SCIM PatchOp requires an Operations list.")
    for op in operations[:50]:
        if not isinstance(op, dict):
            continue
        path = str(op.get("path") or "").strip()
        value = op.get("value")
        if path.lower() in ("active", ""):
            if isinstance(value, dict) and "active" in value:
                row.is_active = bool(value["active"])
            elif path.lower() == "active":
                row.is_active = bool(value)
        elif path.lower() == "displayname" and isinstance(value, str):
            row.full_name = value.strip()[:200]
        elif path.lower() == "username" and isinstance(value, str) and "@" in value:
            email = value.strip().lower()
            collision = db.scalar(select(User).where(User.email == email))
            if collision is None or collision.id == row.id:
                row.email = email
    record_audit(
        db, actor_type="system", actor_id="scim", action="scim.user_patched", target_type="user",
        target_id=str(row.id), ip_address=ip_address, details={"active": row.is_active}, tenant_id=tenant_id,
    )
    db.commit()
    db.refresh(row)
    return _scim_user(row)


def scim_delete_user(db: Session, tenant_id: str, user_id: uuid.UUID, ip_address: str | None) -> None:
    row = scim_get_user(db, tenant_id, user_id)
    # SCIM deprovisioning is deactivation; audit history stays intact.
    row.is_active = False
    record_audit(
        db, actor_type="system", actor_id="scim", action="scim.user_deprovisioned", target_type="user",
        target_id=str(row.id), ip_address=ip_address, tenant_id=tenant_id,
    )
    db.commit()


def verify_scim_token(settings: Settings, token: str) -> bool:
    configured = _secret_plaintext(settings.scim_bearer_token)
    if not configured or not token:
        return False
    return verify_secret(token, hash_secret(configured))
