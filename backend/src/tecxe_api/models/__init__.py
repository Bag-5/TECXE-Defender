"""Import all models so SQLAlchemy metadata and Alembic see every table."""

from tecxe_api.models.audit import AuditLog
from tecxe_api.models.endpoint import (
    AgentCredential,
    Endpoint,
    EndpointHealth,
    EnrollmentToken,
    compute_endpoint_status,
)
from tecxe_api.models.event import Event
from tecxe_api.models.user import User

__all__ = [
    "AgentCredential",
    "AuditLog",
    "Endpoint",
    "EndpointHealth",
    "EnrollmentToken",
    "Event",
    "User",
    "compute_endpoint_status",
]
