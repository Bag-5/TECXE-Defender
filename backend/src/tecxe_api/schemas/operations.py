"""Schemas for detections, alerts, incidents, AI analyses, reports, and response (Phases 16-25)."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator


# --- Detections / Alerts -----------------------------------------------------


class DetectionOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    endpoint_id: uuid.UUID
    rule_id: str
    name: str
    category: str
    description: str
    severity: str
    confidence: int
    recommended_action: str
    evidence: dict[str, Any]
    event_ids: list[Any]
    techniques: list[Any]
    occurred_at: datetime
    created_at: datetime


AlertStatus = Literal["new", "acknowledged", "investigating", "resolved", "false_positive"]


class AlertOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    endpoint_id: uuid.UUID
    detection_id: uuid.UUID | None
    title: str
    description: str
    category: str
    rule_id: str
    severity: str
    confidence: int
    status: str
    evidence: dict[str, Any]
    event_ids: list[Any]
    techniques: list[Any]
    recommended_action: str
    created_at: datetime
    updated_at: datetime
    acknowledged_at: datetime | None
    acknowledged_by_id: uuid.UUID | None
    closed_at: datetime | None
    ai_analysis: dict[str, Any] | None
    ai_model: str | None


class AlertUpdate(BaseModel):
    status: AlertStatus | None = None
    note: str | None = Field(default=None, max_length=2000)


class AiAnalysisOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    target_type: str
    target_id: uuid.UUID
    status: str
    model: str | None
    primary_model: str
    fallback_used: bool
    prompt_version: str
    result: dict[str, Any] | None
    error: str | None
    latency_ms: float | None
    created_at: datetime


# --- Incidents ---------------------------------------------------------------


IncidentStatus = Literal["open", "investigating", "contained", "resolved", "closed"]


class IncidentCreate(BaseModel):
    title: str = Field(min_length=1, max_length=300)
    summary: str = Field(default="", max_length=5000)
    severity: Literal["informational", "low", "medium", "high", "critical"] = "medium"
    alert_ids: list[uuid.UUID] = Field(default_factory=list, max_length=100)


class IncidentUpdate(BaseModel):
    title: str | None = Field(default=None, min_length=1, max_length=300)
    summary: str | None = Field(default=None, max_length=5000)
    status: IncidentStatus | None = None
    severity: Literal["informational", "low", "medium", "high", "critical"] | None = None
    assigned_to_id: uuid.UUID | None = None


class IncidentAlertOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    alert_id: uuid.UUID
    linked_at: datetime
    reason: str
    title: str
    severity: str
    status: str
    endpoint_id: uuid.UUID


class IncidentNoteCreate(BaseModel):
    content: str = Field(min_length=1, max_length=5000)


class IncidentNoteOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    incident_id: uuid.UUID
    author_email: str
    content: str
    created_at: datetime


class IncidentOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    title: str
    summary: str
    status: str
    severity: str
    assigned_to_id: uuid.UUID | None
    created_at: datetime
    updated_at: datetime
    closed_at: datetime | None
    alert_count: int = 0
    endpoint_ids: list[uuid.UUID] = Field(default_factory=list)
    ai_summary: dict[str, Any] | None = None


class IncidentDetailOut(IncidentOut):
    alerts: list[IncidentAlertOut] = Field(default_factory=list)
    notes: list[IncidentNoteOut] = Field(default_factory=list)
    technique_hypotheses: list[dict[str, Any]] = Field(default_factory=list)


class TimelineItem(BaseModel):
    timestamp: datetime
    kind: Literal[
        "event", "alert", "note", "detection", "response_action", "incident_created", "relationship"
    ]
    summary: str
    evidence_class: Literal["confirmed_observation", "inferred_relationship", "analyst_input", "ai_hypothesis"]
    ref_id: str
    endpoint_id: uuid.UUID | None = None
    severity: str | None = None
    details: dict[str, Any] = Field(default_factory=dict)


class IncidentTimelineOut(BaseModel):
    incident_id: uuid.UUID
    generated_at: datetime
    items: list[TimelineItem]
    process_chains: list[dict[str, Any]] = Field(default_factory=list)
    relationships: list[dict[str, Any]] = Field(default_factory=list)
    potential_techniques: list[dict[str, Any]] = Field(default_factory=list)
    summary: str = ""


class IncidentLinkAlert(BaseModel):
    alert_id: uuid.UUID
    reason: str = Field(default="manual link", max_length=200)


# --- Reports -----------------------------------------------------------------


class ReportGenerateRequest(BaseModel):
    title: str | None = Field(default=None, max_length=300)
    include_ai: bool = True


class ReportOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    incident_id: uuid.UUID
    title: str
    version: int
    generated_by_id: uuid.UUID | None
    content: dict[str, Any]
    markdown: str
    created_at: datetime


class ReportSummaryOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    incident_id: uuid.UUID
    title: str
    version: int
    created_at: datetime


# --- Response engine (Phases 24-25) -----------------------------------------


class ResponsePolicyOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    action_type: str
    name: str
    response_level: int
    enabled: bool
    approval_ttl_seconds: int
    description: str
    updated_by_id: uuid.UUID | None
    updated_at: datetime


class ResponsePolicyUpdate(BaseModel):
    enabled: bool | None = None
    approval_ttl_seconds: int | None = Field(default=None, ge=60, le=86400)


class ResponseActionCreate(BaseModel):
    incident_id: uuid.UUID | None = None
    endpoint_id: uuid.UUID
    action_type: str = Field(min_length=1, max_length=100)
    parameters: dict[str, Any] = Field(default_factory=dict)
    justification: str = Field(default="", max_length=2000)

    @field_validator("parameters")
    @classmethod
    def _bound_parameters(cls, value: dict[str, Any]) -> dict[str, Any]:
        import json

        encoded = json.dumps(value, default=str)
        if len(encoded.encode("utf-8")) > 8192:
            raise ValueError("parameters exceed 8 KiB")
        return value


class ResponseActionDecision(BaseModel):
    decision: Literal["approve", "reject"]
    reason: str = Field(default="", max_length=2000)


class ApprovalDecisionOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    response_action_id: uuid.UUID
    decision: str
    decided_by_id: uuid.UUID | None
    decided_by_email: str
    reason: str
    decided_at: datetime
    expires_at: datetime | None


class ResponseActionOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    incident_id: uuid.UUID | None
    endpoint_id: uuid.UUID
    action_type: str
    response_level: int
    parameters: dict[str, Any]
    status: str
    requested_by_id: uuid.UUID | None
    approved_by_id: uuid.UUID | None
    approval_expires_at: datetime | None
    execution_expires_at: datetime | None
    decided_at: datetime | None
    result: dict[str, Any] | None
    failure_reason: str | None
    created_at: datetime
    updated_at: datetime
    policy_name: str | None = None
    approval: ApprovalDecisionOut | None = None


class ResponseActionTypeOut(BaseModel):
    action_type: str
    name: str
    response_level: int
    description: str
    execution_mode: str  # automatic | approval_required | manual_only
    execution_supported: bool = False
