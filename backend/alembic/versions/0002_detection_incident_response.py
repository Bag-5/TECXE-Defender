"""Detection, alerts, incidents, correlation, AI analyses, reports, response policies/actions.

Revision ID: 0002_defense_ops
Revises: 0001_initial
Create Date: 2026-12-16

"""
from __future__ import annotations

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision: str = "0002_defense_ops"
down_revision: Union[str, None] = "0001_initial"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

JsonType = sa.JSON().with_variant(JSONB(), "postgresql")


def upgrade() -> None:
    op.create_table(
        "detections",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("endpoint_id", sa.Uuid(), nullable=False),
        sa.Column("rule_id", sa.String(length=100), nullable=False),
        sa.Column("name", sa.String(length=200), nullable=False),
        sa.Column("category", sa.String(length=64), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("severity", sa.String(length=32), nullable=False),
        sa.Column("confidence", sa.Integer(), nullable=False),
        sa.Column("recommended_action", sa.Text(), nullable=False),
        sa.Column("evidence", JsonType, nullable=False),
        sa.Column("event_ids", JsonType, nullable=False),
        sa.Column("techniques", JsonType, nullable=False),
        sa.Column("fingerprint", sa.String(length=64), nullable=False),
        sa.Column("occurred_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["endpoint_id"], ["endpoints.id"], name="fk_detections_endpoint_id_endpoints", ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id", name="pk_detections"),
        sa.UniqueConstraint("endpoint_id", "rule_id", "fingerprint", name="uq_detections_endpoint_rule_fingerprint"),
    )
    op.create_index("ix_detections_endpoint_id", "detections", ["endpoint_id"])
    op.create_index("ix_detections_endpoint_created", "detections", ["endpoint_id", "created_at"])

    op.create_table(
        "alerts",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("endpoint_id", sa.Uuid(), nullable=False),
        sa.Column("detection_id", sa.Uuid(), nullable=True),
        sa.Column("title", sa.String(length=250), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("category", sa.String(length=64), nullable=False),
        sa.Column("rule_id", sa.String(length=100), nullable=False),
        sa.Column("severity", sa.String(length=32), nullable=False),
        sa.Column("confidence", sa.Integer(), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("evidence", JsonType, nullable=False),
        sa.Column("event_ids", JsonType, nullable=False),
        sa.Column("techniques", JsonType, nullable=False),
        sa.Column("recommended_action", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("acknowledged_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("acknowledged_by_id", sa.Uuid(), nullable=True),
        sa.Column("closed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("ai_analysis", JsonType, nullable=True),
        sa.Column("ai_model", sa.String(length=200), nullable=True),
        sa.ForeignKeyConstraint(["endpoint_id"], ["endpoints.id"], name="fk_alerts_endpoint_id_endpoints", ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["detection_id"], ["detections.id"], name="fk_alerts_detection_id_detections", ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["acknowledged_by_id"], ["users.id"], name="fk_alerts_acknowledged_by_id_users", ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id", name="pk_alerts"),
        sa.UniqueConstraint("detection_id", name="uq_alerts_detection_id"),
    )
    op.create_index("ix_alerts_endpoint_id", "alerts", ["endpoint_id"])
    op.create_index("ix_alerts_endpoint_created", "alerts", ["endpoint_id", "created_at"])
    op.create_index("ix_alerts_status_created", "alerts", ["status", "created_at"])

    op.create_table(
        "incidents",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("title", sa.String(length=300), nullable=False),
        sa.Column("summary", sa.Text(), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("severity", sa.String(length=32), nullable=False),
        sa.Column("created_by_id", sa.Uuid(), nullable=True),
        sa.Column("assigned_to_id", sa.Uuid(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("closed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("ai_summary", JsonType, nullable=True),
        sa.ForeignKeyConstraint(["created_by_id"], ["users.id"], name="fk_incidents_created_by_id_users", ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["assigned_to_id"], ["users.id"], name="fk_incidents_assigned_to_id_users", ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id", name="pk_incidents"),
    )

    op.create_table(
        "incident_alerts",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("incident_id", sa.Uuid(), nullable=False),
        sa.Column("alert_id", sa.Uuid(), nullable=False),
        sa.Column("linked_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("linked_by_id", sa.Uuid(), nullable=True),
        sa.Column("reason", sa.String(length=200), nullable=False),
        sa.ForeignKeyConstraint(["incident_id"], ["incidents.id"], name="fk_incident_alerts_incident_id_incidents", ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["alert_id"], ["alerts.id"], name="fk_incident_alerts_alert_id_alerts", ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["linked_by_id"], ["users.id"], name="fk_incident_alerts_linked_by_id_users", ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id", name="pk_incident_alerts"),
        sa.UniqueConstraint("incident_id", "alert_id", name="uq_incident_alerts_pair"),
    )
    op.create_index("ix_incident_alerts_incident_id", "incident_alerts", ["incident_id"])
    op.create_index("ix_incident_alerts_alert_id", "incident_alerts", ["alert_id"])

    op.create_table(
        "investigation_notes",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("incident_id", sa.Uuid(), nullable=False),
        sa.Column("author_id", sa.Uuid(), nullable=True),
        sa.Column("author_email", sa.String(length=320), nullable=False),
        sa.Column("content", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["incident_id"], ["incidents.id"], name="fk_investigation_notes_incident_id_incidents", ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["author_id"], ["users.id"], name="fk_investigation_notes_author_id_users", ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id", name="pk_investigation_notes"),
    )
    op.create_index("ix_investigation_notes_incident_id", "investigation_notes", ["incident_id"])

    op.create_table(
        "event_relationships",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("endpoint_id", sa.Uuid(), nullable=False),
        sa.Column("source_event_id", sa.Uuid(), nullable=False),
        sa.Column("target_event_id", sa.Uuid(), nullable=False),
        sa.Column("relationship", sa.String(length=64), nullable=False),
        sa.Column("basis", sa.String(length=100), nullable=False),
        sa.Column("confidence", sa.Integer(), nullable=False),
        sa.Column("evidence", JsonType, nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["endpoint_id"], ["endpoints.id"], name="fk_event_relationships_endpoint_id_endpoints", ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["source_event_id"], ["events.id"], name="fk_event_relationships_source_event_id_events", ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["target_event_id"], ["events.id"], name="fk_event_relationships_target_event_id_events", ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id", name="pk_event_relationships"),
        sa.UniqueConstraint("source_event_id", "target_event_id", "relationship", name="uq_event_relationship"),
    )
    op.create_index("ix_event_relationships_endpoint_id", "event_relationships", ["endpoint_id"])
    op.create_index("ix_event_relationships_source_event_id", "event_relationships", ["source_event_id"])
    op.create_index("ix_event_relationships_target_event_id", "event_relationships", ["target_event_id"])

    op.create_table(
        "ai_analyses",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("target_type", sa.String(length=32), nullable=False),
        sa.Column("target_id", sa.Uuid(), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("model", sa.String(length=200), nullable=True),
        sa.Column("primary_model", sa.String(length=200), nullable=False),
        sa.Column("fallback_used", sa.Boolean(), nullable=False),
        sa.Column("prompt_version", sa.String(length=32), nullable=False),
        sa.Column("result", JsonType, nullable=True),
        sa.Column("error", sa.Text(), nullable=True),
        sa.Column("latency_ms", sa.Float(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id", name="pk_ai_analyses"),
    )
    op.create_index("ix_ai_analyses_target_id", "ai_analyses", ["target_id"])

    op.create_table(
        "reports",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("incident_id", sa.Uuid(), nullable=False),
        sa.Column("title", sa.String(length=300), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("generated_by_id", sa.Uuid(), nullable=True),
        sa.Column("content", JsonType, nullable=False),
        sa.Column("markdown", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["incident_id"], ["incidents.id"], name="fk_reports_incident_id_incidents", ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["generated_by_id"], ["users.id"], name="fk_reports_generated_by_id_users", ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id", name="pk_reports"),
    )
    op.create_index("ix_reports_incident_id", "reports", ["incident_id"])

    op.create_table(
        "response_policies",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("action_type", sa.String(length=100), nullable=False),
        sa.Column("name", sa.String(length=200), nullable=False),
        sa.Column("response_level", sa.Integer(), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False),
        sa.Column("approval_ttl_seconds", sa.Integer(), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("updated_by_id", sa.Uuid(), nullable=True),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["updated_by_id"], ["users.id"], name="fk_response_policies_updated_by_id_users", ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id", name="pk_response_policies"),
    )
    op.create_index("ix_response_policies_action_type", "response_policies", ["action_type"], unique=True)

    op.create_table(
        "response_actions",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("incident_id", sa.Uuid(), nullable=True),
        sa.Column("endpoint_id", sa.Uuid(), nullable=False),
        sa.Column("action_type", sa.String(length=100), nullable=False),
        sa.Column("response_level", sa.Integer(), nullable=False),
        sa.Column("parameters", JsonType, nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("requested_by_id", sa.Uuid(), nullable=True),
        sa.Column("approved_by_id", sa.Uuid(), nullable=True),
        sa.Column("approval_expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("result", JsonType, nullable=True),
        sa.Column("failure_reason", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["incident_id"], ["incidents.id"], name="fk_response_actions_incident_id_incidents", ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["endpoint_id"], ["endpoints.id"], name="fk_response_actions_endpoint_id_endpoints", ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["requested_by_id"], ["users.id"], name="fk_response_actions_requested_by_id_users", ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["approved_by_id"], ["users.id"], name="fk_response_actions_approved_by_id_users", ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id", name="pk_response_actions"),
    )
    op.create_index("ix_response_actions_endpoint_id", "response_actions", ["endpoint_id"])
    op.create_index("ix_response_actions_incident_id", "response_actions", ["incident_id"])

    op.create_table(
        "approval_decisions",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("response_action_id", sa.Uuid(), nullable=False),
        sa.Column("decision", sa.String(length=16), nullable=False),
        sa.Column("decided_by_id", sa.Uuid(), nullable=True),
        sa.Column("decided_by_email", sa.String(length=320), nullable=False),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(["response_action_id"], ["response_actions.id"], name="fk_approval_decisions_response_action_id_response_actions", ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["decided_by_id"], ["users.id"], name="fk_approval_decisions_decided_by_id_users", ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id", name="pk_approval_decisions"),
        sa.UniqueConstraint("response_action_id", name="uq_approval_decisions_action"),
    )
    op.create_index("ix_approval_decisions_response_action_id", "approval_decisions", ["response_action_id"])


def downgrade() -> None:
    op.drop_index("ix_approval_decisions_response_action_id", table_name="approval_decisions")
    op.drop_table("approval_decisions")
    op.drop_index("ix_response_actions_incident_id", table_name="response_actions")
    op.drop_index("ix_response_actions_endpoint_id", table_name="response_actions")
    op.drop_table("response_actions")
    op.drop_index("ix_response_policies_action_type", table_name="response_policies")
    op.drop_table("response_policies")
    op.drop_index("ix_reports_incident_id", table_name="reports")
    op.drop_table("reports")
    op.drop_index("ix_ai_analyses_target_id", table_name="ai_analyses")
    op.drop_table("ai_analyses")
    op.drop_index("ix_event_relationships_target_event_id", table_name="event_relationships")
    op.drop_index("ix_event_relationships_source_event_id", table_name="event_relationships")
    op.drop_index("ix_event_relationships_endpoint_id", table_name="event_relationships")
    op.drop_table("event_relationships")
    op.drop_index("ix_investigation_notes_incident_id", table_name="investigation_notes")
    op.drop_table("investigation_notes")
    op.drop_index("ix_incident_alerts_alert_id", table_name="incident_alerts")
    op.drop_index("ix_incident_alerts_incident_id", table_name="incident_alerts")
    op.drop_table("incident_alerts")
    op.drop_table("incidents")
    op.drop_index("ix_alerts_status_created", table_name="alerts")
    op.drop_index("ix_alerts_endpoint_created", table_name="alerts")
    op.drop_index("ix_alerts_endpoint_id", table_name="alerts")
    op.drop_table("alerts")
    op.drop_index("ix_detections_endpoint_created", table_name="detections")
    op.drop_index("ix_detections_endpoint_id", table_name="detections")
    op.drop_table("detections")
