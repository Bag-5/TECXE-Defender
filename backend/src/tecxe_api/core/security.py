"""Password hashing, token hashing, and access-token creation/verification.

Uses standard primitives only: PBKDF2-HMAC-SHA256 (stdlib hashlib), SHA-256 for
opaque token storage, and HS256 JWTs via PyJWT. No custom cryptography.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any, Literal

import jwt

from tecxe_api.core.config import Settings

_PBKDF2_ITERATIONS = 600_000
_PBKDF2_ALGORITHM = "pbkdf2_sha256"
_JWT_ISSUER = "tecxe-defender"
_JWT_AUDIENCE = "tecxe-dashboard"


def _b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64d(text: str) -> bytes:
    padding = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + padding)


def hash_password(password: str) -> str:
    if not password:
        raise ValueError("password must not be empty")
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, _PBKDF2_ITERATIONS
    )
    return f"{_PBKDF2_ALGORITHM}${_PBKDF2_ITERATIONS}${_b64e(salt)}${_b64e(digest)}"


def verify_password(password: str, encoded: str) -> bool:
    try:
        algorithm, iterations_text, salt_text, digest_text = encoded.split("$")
        if algorithm != _PBKDF2_ALGORITHM:
            return False
        iterations = int(iterations_text)
        salt = _b64d(salt_text)
        expected = _b64d(digest_text)
    except (ValueError, TypeError):
        return False
    actual = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, iterations
    )
    return hmac.compare_digest(actual, expected)


def hash_secret(secret: str) -> str:
    """Opaque high-entropy tokens/credentials are stored as SHA-256 digests."""
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()


def verify_secret(secret: str, expected_hash: str) -> bool:
    return hmac.compare_digest(hash_secret(secret), expected_hash)


def generate_token(num_bytes: int = 32) -> str:
    return secrets.token_urlsafe(num_bytes)


def generate_agent_secret() -> str:
    return secrets.token_urlsafe(32)


def create_access_token(
    settings: Settings,
    *,
    user_id: str,
    role: str,
    expires_minutes: int | None = None,
) -> tuple[str, int]:
    now = datetime.now(timezone.utc)
    ttl_minutes = expires_minutes or settings.access_token_expire_minutes
    expires = now + timedelta(minutes=ttl_minutes)
    payload: dict[str, Any] = {
        "sub": user_id,
        "role": role,
        "type": "access",
        "iss": _JWT_ISSUER,
        "aud": _JWT_AUDIENCE,
        "iat": int(now.timestamp()),
        "exp": int(expires.timestamp()),
        "jti": secrets.token_hex(16),
    }
    token = jwt.encode(payload, settings.secret_key, algorithm="HS256")
    return token, ttl_minutes * 60


def decode_access_token(settings: Settings, token: str) -> dict[str, Any] | None:
    try:
        payload = jwt.decode(
            token,
            settings.secret_key,
            algorithms=["HS256"],
            issuer=_JWT_ISSUER,
            audience=_JWT_AUDIENCE,
            options={"require": ["sub", "exp", "iat", "type"]},
        )
    except jwt.PyJWTError:
        return None
    if payload.get("type") != "access":
        return None
    return payload


# --- Role model -------------------------------------------------------------

Role = Literal["admin", "analyst", "viewer"]
ROLES: tuple[str, ...] = ("admin", "analyst", "viewer")

# Capability map: least privilege by default.
ROLE_PERMISSIONS: dict[str, frozenset[str]] = {
    "admin": frozenset(
        {
            "users:read",
            "users:write",
            "enrollment:write",
            "endpoints:read",
            "endpoints:write",
            "events:read",
            "audit:read",
            "detections:read",
            "alerts:read",
            "alerts:write",
            "incidents:read",
            "incidents:write",
            "reports:read",
            "reports:write",
            "ai:use",
            "response:read",
            "response:write",
            "response:approve",
            "policies:read",
            "policies:write",
            "rules:read",
            "rules:write",
            "rules:approve",
            "intel:read",
            "intel:write",
            "vulns:read",
            "risk:read",
            "sandbox:request",
            "sandbox:approve",
            # Phases 59-80
            "hunting:read",
            "hunting:write",
            "console:read",
            "console:write",
            "forensics:read",
            "forensics:write",
            "forensics:approve",
            "retention:read",
            "retention:write",
            "playbooks:read",
            "playbooks:write",
            "playbooks:run",
            "playbooks:approve",
            "notifications:read",
            "notifications:write",
            "tickets:read",
            "tickets:write",
            "siem:read",
            "siem:write",
            "apikeys:read",
            "apikeys:write",
            "tenants:read",
            "tenants:write",
            "sso:read",
            "sso:write",
            "directories:write",
            "groups:read",
            "groups:write",
            "policy_profiles:read",
            "policy_profiles:write",
            "compliance:read",
            "compliance:write",
            "dashboards:read",
            "dashboards:write",
            "audit:verify",
            "ai:configure",
        }
    ),
    "analyst": frozenset(
        {
            "endpoints:read",
            "events:read",
            "detections:read",
            "alerts:read",
            "alerts:write",
            "incidents:read",
            "incidents:write",
            "reports:read",
            "reports:write",
            "ai:use",
            "response:read",
            "response:write",
            "policies:read",
            "rules:read",
            "rules:write",
            "intel:read",
            "intel:write",
            "vulns:read",
            "risk:read",
            "sandbox:request",
            # Phases 59-80
            "hunting:read",
            "hunting:write",
            "console:read",
            "console:write",
            "forensics:read",
            "forensics:write",
            "retention:read",
            "playbooks:read",
            "playbooks:write",
            "playbooks:run",
            "notifications:read",
            "notifications:write",
            "tickets:read",
            "tickets:write",
            "siem:read",
            "groups:read",
            "policy_profiles:read",
            "compliance:read",
            "dashboards:read",
            "dashboards:write",
        }
    ),
    "viewer": frozenset(
        {
            "endpoints:read",
            "events:read",
            "detections:read",
            "alerts:read",
            "incidents:read",
            "reports:read",
            "response:read",
            "policies:read",
            "rules:read",
            "intel:read",
            "vulns:read",
            "risk:read",
            # Phases 59-80
            "hunting:read",
            "console:read",
            "forensics:read",
            "retention:read",
            "playbooks:read",
            "notifications:read",
            "tickets:read",
            "siem:read",
            "groups:read",
            "policy_profiles:read",
            "compliance:read",
            "dashboards:read",
        }
    ),
}


def role_has_permission(role: str, permission: str) -> bool:
    return permission in ROLE_PERMISSIONS.get(role, frozenset())
