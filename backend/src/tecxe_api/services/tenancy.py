"""Phase 75: tenant scoping helpers.

Every tenant-owned table carries ``tenant_id``. Routes filter queries with
:func:`scoped` and reject cross-tenant object access with :func:`ensure_tenant`.
On PostgreSQL the request also gets ``app.tenant_id`` set for the connection,
which activates the row-level security policies created in migration 0006.
"""

from __future__ import annotations

from typing import Any, TypeVar

from sqlalchemy import Select, text
from sqlalchemy.orm import Session

from tecxe_api.core.errors import NotFoundError
from tecxe_api.models import User

T = TypeVar("T")

DEFAULT_TENANT = "default"


def tenant_of(user: User | None) -> str:
    if user is None:
        return DEFAULT_TENANT
    return getattr(user, "tenant_id", None) or DEFAULT_TENANT


def apply_tenant_context(db: Session, tenant_id: str) -> None:
    """Set the transaction-local RLS context on PostgreSQL (no-op elsewhere)."""
    bind = db.get_bind()
    if bind is not None and bind.dialect.name == "postgresql":
        try:
            db.execute(text("SELECT set_config('app.tenant_id', :tenant, true)"), {"tenant": tenant_id})
        except Exception:
            # Context setting must never take the request down; query-layer scoping still applies.
            pass


def scoped(statement: Select, model: Any, tenant_id: str) -> Select:
    return statement.where(model.tenant_id == tenant_id)


def ensure_tenant(obj: Any, tenant_id: str, label: str = "Resource") -> Any:
    if obj is None or getattr(obj, "tenant_id", None) != tenant_id:
        raise NotFoundError(f"{label} was not found.")
    return obj
