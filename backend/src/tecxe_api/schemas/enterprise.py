"""Request schemas for Phases 59-80 routes (hunting through enterprise)."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator


def _bounded_json(value: Any, limit: int = 16_384) -> Any:
    import json

    if len(json.dumps(value, default=str).encode("utf-8")) > limit:
        raise ValueError(f"value exceeds {limit} bytes")
    return value


# --- Hunting ---------------------------------------------------------------


class HuntQueryRequest(BaseModel):
    query: str = Field(min_length=1, max_length=4000)
    limit: int | None = Field(default=None, ge=1, le=500)


class SavedQueryCreate(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    description: str = Field(default="", max_length=2000)
    query_text: str = Field(min_length=1, max_length=4000)
    is_shared: bool = True


class SavedQueryUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=100)
    description: str | None = Field(default=None, max_length=2000)
    query_text: str | None = Field(default=None, min_length=1, max_length=4000)
    is_shared: bool | None = None


# --- Console ---------------------------------------------------------------


class ConsoleSessionCreate(BaseModel):
    endpoint_id: uuid.UUID
    reason: str = Field(min_length=1, max_length=1000)


class ConsoleCommandCreate(BaseModel):
    command: str = Field(min_length=1, max_length=64)
    args: dict[str, Any] = Field(default_factory=dict)


# --- Forensics -------------------------------------------------------------

ForensicStatus = Literal["succeeded", "failed", "partial"]


class ForensicsRequestCreate(BaseModel):
    endpoint_id: uuid.UUID
    incident_id: uuid.UUID | None = None
    artifacts: list[str] = Field(min_length=1, max_length=7)
    reason: str = Field(min_length=1, max_length=1000)


class ForensicsDecision(BaseModel):
    approve: bool
    reason: str = Field(default="", max_length=500)


class ForensicsCompleteIn(BaseModel):
    status: Literal["completed", "failed"]
    failure_reason: str | None = Field(default=None, max_length=1000)


# --- Retention -------------------------------------------------------------


class RetentionPolicyUpdate(BaseModel):
    hot_days: int | None = Field(default=None, ge=1, le=3650)
    archive_days: int | None = Field(default=None, ge=1, le=3650)
    enabled: bool | None = None


# --- Playbooks -------------------------------------------------------------


class PlaybookCreate(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    description: str = Field(default="", max_length=2000)
    definition: dict[str, Any] | str
    trigger: dict[str, Any] | None = None

    @field_validator("definition")
    @classmethod
    def _bound_definition(cls, value: Any) -> Any:
        if isinstance(value, dict):
            _bounded_json(value, 32_768)
        return value


class PlaybookUpdate(BaseModel):
    description: str | None = Field(default=None, max_length=2000)
    definition: dict[str, Any] | str | None = None
    trigger: dict[str, Any] | None = None
    change_note: str = Field(default="", max_length=500)

    @field_validator("definition")
    @classmethod
    def _bound_definition(cls, value: Any) -> Any:
        if isinstance(value, dict):
            _bounded_json(value, 32_768)
        return value


class PlaybookStatusUpdate(BaseModel):
    status: Literal["draft", "active", "disabled"]


class PlaybookRunCreate(BaseModel):
    mode: Literal["dry_run", "live"] = "dry_run"
    alert_id: uuid.UUID | None = None
    incident_id: uuid.UUID | None = None


# --- Notifications ---------------------------------------------------------


class NotificationChannelCreate(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    kind: Literal["webhook", "slack", "teams", "pagerduty", "email"]
    config: dict[str, Any] = Field(default_factory=dict)

    @field_validator("config")
    @classmethod
    def _bound_config(cls, value: dict[str, Any]) -> dict[str, Any]:
        return _bounded_json(value, 8_192)


class NotificationChannelUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=100)
    config: dict[str, Any] | None = None
    enabled: bool | None = None


class NotificationRuleCreate(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    severities: list[str] = Field(default_factory=list, max_length=10)
    categories: list[str] = Field(default_factory=list, max_length=30)
    rule_ids: list[str] = Field(default_factory=list, max_length=100)
    channel_ids: list[uuid.UUID] = Field(default_factory=list, max_length=30)
    on_call: dict[str, Any] = Field(default_factory=dict)
    enabled: bool = True

    @field_validator("on_call")
    @classmethod
    def _bound_on_call(cls, value: dict[str, Any]) -> dict[str, Any]:
        return _bounded_json(value, 8_192)


class NotificationRuleUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=100)
    severities: list[str] | None = Field(default=None, max_length=10)
    categories: list[str] | None = Field(default=None, max_length=30)
    rule_ids: list[str] | None = Field(default=None, max_length=100)
    channel_ids: list[uuid.UUID] | None = Field(default=None, max_length=30)
    on_call: dict[str, Any] | None = None
    enabled: bool | None = None


class NotificationSend(BaseModel):
    channel_ids: list[uuid.UUID] = Field(min_length=1, max_length=20)
    subject: str = Field(min_length=1, max_length=300)
    body: str = Field(min_length=1, max_length=8000)
    alert_id: uuid.UUID | None = None
    incident_id: uuid.UUID | None = None


class NotificationTest(BaseModel):
    subject: str = Field(default="TECXE-Defender test notification", max_length=300)
    body: str = Field(default="This is a test delivery from TECXE-Defender.", max_length=2000)


# --- Ticketing -------------------------------------------------------------


class TicketingConfigUpsert(BaseModel):
    provider: Literal["jira", "servicenow"]
    base_url: str = Field(min_length=1, max_length=500)
    config: dict[str, Any] = Field(default_factory=dict)


class TicketLinkCreate(BaseModel):
    incident_id: uuid.UUID
    provider: Literal["jira", "servicenow"]


# --- SIEM / API keys -------------------------------------------------------


class SiemTargetCreate(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    kind: Literal["syslog_cef", "splunk_hec", "elastic_http", "sentinel_http", "webhook"]
    config: dict[str, Any] = Field(default_factory=dict)
    min_severity: Literal["informational", "low", "medium", "high", "critical"] = "medium"


class SiemTargetUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=100)
    config: dict[str, Any] | None = None
    min_severity: Literal["informational", "low", "medium", "high", "critical"] | None = None
    enabled: bool | None = None


class ApiKeyCreate(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    scopes: list[str] = Field(min_length=1, max_length=10)
    expires_in_days: int | None = Field(default=None, ge=1, le=3650)


# --- AI ops ----------------------------------------------------------------


class AiTriageRequest(BaseModel):
    alert_id: uuid.UUID


class NlQueryRequest(BaseModel):
    question: str = Field(min_length=1, max_length=500)


class ChatMessage(BaseModel):
    role: Literal["user", "assistant"]
    content: str = Field(min_length=1, max_length=1000)


class ChatRequest(BaseModel):
    message: str = Field(min_length=1, max_length=1000)
    page: str | None = Field(default=None, max_length=200)
    messages: list[ChatMessage] = Field(default_factory=list, max_length=6)


class AiReportRequest(BaseModel):
    incident_id: uuid.UUID
    use_ai: bool = True


# --- Identity / enterprise -------------------------------------------------


class TenantCreate(BaseModel):
    id: str = Field(min_length=2, max_length=36, pattern=r"^[a-z0-9][a-z0-9-]*$")
    name: str = Field(min_length=1, max_length=200)


class TenantUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=200)
    active: bool | None = None


class MfaEnrollConfirm(BaseModel):
    code: str = Field(min_length=6, max_length=12)


class MfaDisable(BaseModel):
    code: str = Field(min_length=6, max_length=24)


class SsoProviderCreate(BaseModel):
    name: str = Field(min_length=1, max_length=64)
    issuer: str = Field(min_length=1, max_length=500)
    client_id: str = Field(min_length=1, max_length=300)
    client_secret: str = Field(default="", max_length=500)
    scopes: str = Field(default="openid email profile", max_length=300)


class SsoProviderUpdate(BaseModel):
    issuer: str | None = Field(default=None, max_length=500)
    client_id: str | None = Field(default=None, max_length=300)
    client_secret: str | None = Field(default=None, max_length=500)
    scopes: str | None = Field(default=None, max_length=300)
    enabled: bool | None = None


class SsoStartRequest(BaseModel):
    provider_id: uuid.UUID
    tenant_id: str = Field(default="default", max_length=36)


class HostGroupCreate(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    description: str = Field(default="", max_length=1000)
    match_tags: list[str] = Field(default_factory=list, max_length=30)
    match_os: list[str] = Field(default_factory=list, max_length=30)
    priority: int = Field(default=0, ge=-1000, le=1000)


class HostGroupUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=100)
    description: str | None = Field(default=None, max_length=1000)
    match_tags: list[str] | None = Field(default=None, max_length=30)
    match_os: list[str] | None = Field(default=None, max_length=30)
    priority: int | None = Field(default=None, ge=-1000, le=1000)


class PolicyProfileCreate(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    description: str = Field(default="", max_length=1000)
    definition: dict[str, Any] = Field(default_factory=dict)


class PolicyProfileUpdate(BaseModel):
    description: str | None = Field(default=None, max_length=1000)
    definition: dict[str, Any] | None = None
    change_note: str = Field(default="", max_length=500)


class PolicyProfileStatusUpdate(BaseModel):
    status: Literal["draft", "active", "disabled"]


class PolicyAssignmentCreate(BaseModel):
    profile_id: uuid.UUID
    group_id: uuid.UUID | None = None
    endpoint_id: uuid.UUID | None = None
    priority: int = Field(default=0, ge=-1000, le=1000)


class ComplianceReportCreate(BaseModel):
    framework: Literal["cis", "iso27001", "soc2", "pci_dss"]
    period_start: datetime | None = None
    period_end: datetime | None = None


class DashboardReportCreate(BaseModel):
    kind: Literal["soc", "executive"]
    period_days: int = Field(default=30, ge=1, le=365)
