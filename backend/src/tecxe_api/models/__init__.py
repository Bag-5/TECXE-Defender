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
from tecxe_api.models.response import *  # noqa: F401,F403
from tecxe_api.models.user import User
from tecxe_api.models.detection import (
    ALERT_STATUSES,
    INCIDENT_STATUSES,
    SEVERITIES,
    SEVERITY_RANK,
    AiAnalysis,
    Alert,
    Detection,
    EventRelationship,
    Incident,
    IncidentAlert,
    InvestigationNote,
    Report,
)
from tecxe_api.models.response import (
    RESPONSE_ACTION_STATUSES,
    ApprovalDecision,
    ResponseAction,
    ResponsePolicy,
)

__all__ = [
    "AgentCredential",
    "AiAnalysis",
    "Alert",
    "ALERT_STATUSES",
    "ApprovalDecision",
    "AuditLog",
    "Detection",
    "Endpoint",
    "EndpointHealth",
    "EnrollmentToken",
    "Event",
    "EventRelationship",
    "Incident",
    "IncidentAlert",
    "INCIDENT_STATUSES",
    "InvestigationNote",
    "Report",
    "ResponseAction",
    "ResponsePolicy",
    "RESPONSE_ACTION_STATUSES",
    "SEVERITIES",
    "SEVERITY_RANK",
    "User",
    "compute_endpoint_status",
]
