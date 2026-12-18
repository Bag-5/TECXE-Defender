"""Phases 59-80: hunting, investigations, console, forensics, retention,
playbooks, notifications, ticketing, SIEM/API keys, AI ops, tenants/SSO/MFA,
policy profiles, compliance, dashboards, audit hash chain.

Revision ID: 0006_phases_59_80
Revises: 0005_phases_37_58
Create Date: 2026-12-18
"""
from __future__ import annotations

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy import Text
from sqlalchemy.dialects import postgresql

revision: str = "0006_phases_59_80"
down_revision: Union[str, None] = "0005_phases_37_58"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

JSON = sa.JSON().with_variant(postgresql.JSONB(astext_type=Text()), "postgresql")


def _tables() -> set[str]:
    return set(sa.inspect(op.get_bind()).get_table_names())


def _columns(table: str) -> set[str]:
    return {col["name"] for col in sa.inspect(op.get_bind()).get_columns(table)}


def _add(table: str, name: str, column: sa.Column) -> None:
    if name not in _columns(table):
        op.add_column(table, column)


def _idx(name: str, table: str, cols: list[str], unique: bool = False) -> None:
    existing = {i["name"] for i in sa.inspect(op.get_bind()).get_indexes(table)}
    if name not in existing:
        op.create_index(name, table, cols, unique=unique)


def _create(name: str, *columns: sa.Column, constraints: tuple = ()) -> None:
    if name in _tables():
        return
    op.create_table(name, *columns, *constraints)


def upgrade() -> None:
    # --- Phase 75-78 columns on existing tables ------------------------------
    for table in (
        "users", "endpoints", "events", "alerts", "incidents",
        "response_policies", "response_actions", "audit_logs",
    ):
        _add(table, "tenant_id", sa.Column("tenant_id", sa.String(36), nullable=False, server_default="default"))
        _idx(f"ix_{table}_tenant_id", table, ["tenant_id"])

    _add("users", "is_platform_admin", sa.Column("is_platform_admin", sa.Boolean(), nullable=False, server_default=sa.false()))
    _add("users", "mfa_enabled", sa.Column("mfa_enabled", sa.Boolean(), nullable=False, server_default=sa.false()))
    _add("users", "mfa_totp_secret", sa.Column("mfa_totp_secret", sa.String(128), nullable=True))
    _add("users", "mfa_recovery_hashes", sa.Column("mfa_recovery_hashes", JSON, nullable=False, server_default="[]"))
    _add("users", "sso_provider", sa.Column("sso_provider", sa.String(64), nullable=True))
    _add("users", "sso_subject", sa.Column("sso_subject", sa.String(300), nullable=True))
    _add("endpoints", "tags", sa.Column("tags", JSON, nullable=False, server_default="[]"))
    _add("endpoints", "isolated", sa.Column("isolated", sa.Boolean(), nullable=False, server_default=sa.false()))
    _add("endpoints", "isolation_reason", sa.Column("isolation_reason", sa.String(500), nullable=True))
    _add("audit_logs", "prev_hash", sa.Column("prev_hash", sa.String(64), nullable=True))
    _add("audit_logs", "entry_hash", sa.Column("entry_hash", sa.String(64), nullable=True))

    # --- Phase 59 saved queries ---------------------------------------------
    _create(
        "saved_queries",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("tenant_id", sa.String(36), nullable=False, server_default="default"),
        sa.Column("name", sa.String(100), nullable=False),
        sa.Column("description", sa.Text(), nullable=False, server_default=""),
        sa.Column("query_text", sa.Text(), nullable=False),
        sa.Column("owner_id", sa.Uuid(), nullable=True),
        sa.Column("is_shared", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_saved_queries")),
        sa.UniqueConstraint("tenant_id", "name", name="uq_saved_queries_tenant_name"),
    )
    _idx("ix_saved_queries_tenant_id", "saved_queries", ["tenant_id"])

    # --- Phase 62 live console ----------------------------------------------
    _create(
        "console_sessions",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("tenant_id", sa.String(36), nullable=False, server_default="default"),
        sa.Column("endpoint_id", sa.Uuid(), nullable=False),
        sa.Column("analyst_id", sa.Uuid(), nullable=True),
        sa.Column("status", sa.String(16), nullable=False, server_default="open"),
        sa.Column("reason", sa.Text(), nullable=False, server_default=""),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("closed_at", sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_console_sessions")),
    )
    _idx("ix_console_sessions_endpoint_id", "console_sessions", ["endpoint_id"])
    _idx("ix_console_sessions_tenant_id", "console_sessions", ["tenant_id"])
    _create(
        "console_commands",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("tenant_id", sa.String(36), nullable=False, server_default="default"),
        sa.Column("session_id", sa.Uuid(), nullable=False),
        sa.Column("endpoint_id", sa.Uuid(), nullable=False),
        sa.Column("command", sa.String(64), nullable=False),
        sa.Column("args", JSON, nullable=False, server_default="{}"),
        sa.Column("status", sa.String(16), nullable=False, server_default="queued"),
        sa.Column("output", sa.Text(), nullable=True),
        sa.Column("output_sha256", sa.String(64), nullable=True),
        sa.Column("error", sa.Text(), nullable=True),
        sa.Column("issued_by_id", sa.Uuid(), nullable=True),
        sa.Column("issued_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("dispatched_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_console_commands")),
    )
    _idx("ix_console_commands_session_id", "console_commands", ["session_id"])
    _idx("ix_console_commands_tenant_id", "console_commands", ["tenant_id"])
    _idx("ix_console_commands_status", "console_commands", ["status", "expires_at"])

    # --- Phase 63 forensics --------------------------------------------------
    _create(
        "forensic_collections",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("tenant_id", sa.String(36), nullable=False, server_default="default"),
        sa.Column("endpoint_id", sa.Uuid(), nullable=False),
        sa.Column("incident_id", sa.Uuid(), nullable=True),
        sa.Column("artifacts", JSON, nullable=False, server_default="[]"),
        sa.Column("reason", sa.Text(), nullable=False, server_default=""),
        sa.Column("status", sa.String(24), nullable=False, server_default="pending_approval"),
        sa.Column("requested_by_id", sa.Uuid(), nullable=True),
        sa.Column("approved_by_id", sa.Uuid(), nullable=True),
        sa.Column("failure_reason", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("approved_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_forensic_collections")),
    )
    _idx("ix_forensic_collections_endpoint_id", "forensic_collections", ["endpoint_id"])
    _idx("ix_forensic_collections_tenant_id", "forensic_collections", ["tenant_id"])
    _create(
        "forensic_artifacts",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("collection_id", sa.Uuid(), nullable=False),
        sa.Column("tenant_id", sa.String(36), nullable=False, server_default="default"),
        sa.Column("name", sa.String(200), nullable=False),
        sa.Column("artifact_type", sa.String(64), nullable=False),
        sa.Column("size_bytes", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("sha256", sa.String(64), nullable=False),
        sa.Column("storage_path", sa.String(600), nullable=False),
        sa.Column("sequence", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("custody", JSON, nullable=False, server_default="{}"),
        sa.Column("collected_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_forensic_artifacts")),
        sa.UniqueConstraint("collection_id", "name", name="uq_forensic_artifacts_collection_name"),
    )
    _idx("ix_forensic_artifacts_collection_id", "forensic_artifacts", ["collection_id"])
    _idx("ix_forensic_artifacts_tenant_id", "forensic_artifacts", ["tenant_id"])

    # --- Phase 64 retention --------------------------------------------------
    _create(
        "retention_policies",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("tenant_id", sa.String(36), nullable=False, server_default="default"),
        sa.Column("hot_days", sa.Integer(), nullable=False, server_default="30"),
        sa.Column("archive_days", sa.Integer(), nullable=False, server_default="365"),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("updated_by_id", sa.Uuid(), nullable=True),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_retention_policies")),
    )
    _idx("ix_retention_policies_tenant_id", "retention_policies", ["tenant_id"], unique=True)
    _create(
        "telemetry_archives",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("tenant_id", sa.String(36), nullable=False, server_default="default"),
        sa.Column("period_start", sa.DateTime(timezone=True), nullable=False),
        sa.Column("period_end", sa.DateTime(timezone=True), nullable=False),
        sa.Column("format", sa.String(16), nullable=False, server_default="jsonl.gz"),
        sa.Column("path", sa.String(600), nullable=False),
        sa.Column("sha256", sa.String(64), nullable=False),
        sa.Column("row_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("size_bytes", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_telemetry_archives")),
        sa.UniqueConstraint("tenant_id", "period_start", name="uq_archives_tenant_period"),
    )
    _idx("ix_telemetry_archives_tenant_id", "telemetry_archives", ["tenant_id"])

    # --- Phase 67 playbooks --------------------------------------------------
    _create(
        "playbooks",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("tenant_id", sa.String(36), nullable=False, server_default="default"),
        sa.Column("name", sa.String(100), nullable=False),
        sa.Column("description", sa.Text(), nullable=False, server_default=""),
        sa.Column("status", sa.String(16), nullable=False, server_default="draft"),
        sa.Column("current_version", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("definition", JSON, nullable=False, server_default="{}"),
        sa.Column("trigger", JSON, nullable=False, server_default="{}"),
        sa.Column("created_by_id", sa.Uuid(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_playbooks")),
        sa.UniqueConstraint("tenant_id", "name", name="uq_playbooks_tenant_name"),
    )
    _idx("ix_playbooks_tenant_id", "playbooks", ["tenant_id"])
    _create(
        "playbook_versions",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("playbook_id", sa.Uuid(), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("definition", JSON, nullable=False, server_default="{}"),
        sa.Column("change_note", sa.String(500), nullable=False, server_default=""),
        sa.Column("created_by_id", sa.Uuid(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_playbook_versions")),
        sa.UniqueConstraint("playbook_id", "version", name="uq_playbook_versions_pair"),
    )
    _idx("ix_playbook_versions_playbook_id", "playbook_versions", ["playbook_id"])
    _create(
        "playbook_runs",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("tenant_id", sa.String(36), nullable=False, server_default="default"),
        sa.Column("playbook_id", sa.Uuid(), nullable=False),
        sa.Column("playbook_version", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("alert_id", sa.Uuid(), nullable=True),
        sa.Column("incident_id", sa.Uuid(), nullable=True),
        sa.Column("mode", sa.String(16), nullable=False, server_default="live"),
        sa.Column("status", sa.String(24), nullable=False, server_default="running"),
        sa.Column("context", JSON, nullable=False, server_default="{}"),
        sa.Column("steps", JSON, nullable=False, server_default="[]"),
        sa.Column("requested_by_id", sa.Uuid(), nullable=True),
        sa.Column("approved_by_id", sa.Uuid(), nullable=True),
        sa.Column("error", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_playbook_runs")),
    )
    _idx("ix_playbook_runs_playbook_id", "playbook_runs", ["playbook_id"])
    _idx("ix_playbook_runs_tenant_id", "playbook_runs", ["tenant_id"])

    # --- Phase 68 notifications ---------------------------------------------
    _create(
        "notification_channels",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("tenant_id", sa.String(36), nullable=False, server_default="default"),
        sa.Column("name", sa.String(100), nullable=False),
        sa.Column("kind", sa.String(24), nullable=False),
        sa.Column("config", JSON, nullable=False, server_default="{}"),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("created_by_id", sa.Uuid(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_notification_channels")),
        sa.UniqueConstraint("tenant_id", "name", name="uq_notification_channels_tenant_name"),
    )
    _idx("ix_notification_channels_tenant_id", "notification_channels", ["tenant_id"])
    _create(
        "notification_rules",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("tenant_id", sa.String(36), nullable=False, server_default="default"),
        sa.Column("name", sa.String(100), nullable=False),
        sa.Column("severities", JSON, nullable=False, server_default="[]"),
        sa.Column("categories", JSON, nullable=False, server_default="[]"),
        sa.Column("rule_ids", JSON, nullable=False, server_default="[]"),
        sa.Column("channel_ids", JSON, nullable=False, server_default="[]"),
        sa.Column("on_call", JSON, nullable=False, server_default="{}"),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_notification_rules")),
    )
    _idx("ix_notification_rules_tenant_id", "notification_rules", ["tenant_id"])
    _create(
        "notification_deliveries",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("tenant_id", sa.String(36), nullable=False, server_default="default"),
        sa.Column("channel_id", sa.Uuid(), nullable=False),
        sa.Column("alert_id", sa.Uuid(), nullable=True),
        sa.Column("incident_id", sa.Uuid(), nullable=True),
        sa.Column("subject", sa.String(300), nullable=False, server_default=""),
        sa.Column("body", sa.Text(), nullable=False, server_default=""),
        sa.Column("payload", JSON, nullable=False, server_default="{}"),
        sa.Column("status", sa.String(16), nullable=False, server_default="queued"),
        sa.Column("attempts", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("max_attempts", sa.Integer(), nullable=False, server_default="3"),
        sa.Column("next_attempt_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_error", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("sent_at", sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_notification_deliveries")),
    )
    _idx("ix_notification_deliveries_channel_id", "notification_deliveries", ["channel_id"])
    _idx("ix_notification_deliveries_tenant_id", "notification_deliveries", ["tenant_id"])
    _idx("ix_notification_deliveries_status", "notification_deliveries", ["status", "next_attempt_at"])

    # --- Phase 69 ticketing --------------------------------------------------
    _create(
        "ticket_links",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("tenant_id", sa.String(36), nullable=False, server_default="default"),
        sa.Column("incident_id", sa.Uuid(), nullable=False),
        sa.Column("provider", sa.String(32), nullable=False),
        sa.Column("external_id", sa.String(200), nullable=False),
        sa.Column("external_key", sa.String(100), nullable=False, server_default=""),
        sa.Column("external_url", sa.String(600), nullable=False, server_default=""),
        sa.Column("external_status", sa.String(100), nullable=False, server_default=""),
        sa.Column("external_updated_at", sa.String(64), nullable=True),
        sa.Column("sync_state", JSON, nullable=False, server_default="{}"),
        sa.Column("created_by_id", sa.Uuid(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_synced_at", sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_ticket_links")),
        sa.UniqueConstraint("incident_id", "provider", name="uq_tickets_incident_provider"),
    )
    _idx("ix_ticket_links_incident_id", "ticket_links", ["incident_id"])
    _idx("ix_ticket_links_tenant_id", "ticket_links", ["tenant_id"])

    _create(
        "ticketing_configs",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("tenant_id", sa.String(36), nullable=False, server_default="default"),
        sa.Column("provider", sa.String(32), nullable=False),
        sa.Column("base_url", sa.String(500), nullable=False),
        sa.Column("config", JSON, nullable=False, server_default="{}"),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_ticketing_configs")),
        sa.UniqueConstraint("tenant_id", "provider", name="uq_ticketing_tenant_provider"),
    )
    _idx("ix_ticketing_configs_tenant_id", "ticketing_configs", ["tenant_id"])

    # --- Phase 70 SIEM + API keys -------------------------------------------
    _create(
        "siem_targets",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("tenant_id", sa.String(36), nullable=False, server_default="default"),
        sa.Column("name", sa.String(100), nullable=False),
        sa.Column("kind", sa.String(32), nullable=False),
        sa.Column("config", JSON, nullable=False, server_default="{}"),
        sa.Column("min_severity", sa.String(16), nullable=False, server_default="medium"),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_siem_targets")),
    )
    _idx("ix_siem_targets_tenant_id", "siem_targets", ["tenant_id"])
    _create(
        "siem_export_cursors",
        sa.Column("target_id", sa.Uuid(), nullable=False),
        sa.Column("last_created_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_alert_id", sa.Uuid(), nullable=True),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("target_id", name=op.f("pk_siem_export_cursors")),
    )
    _create(
        "siem_export_runs",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("target_id", sa.Uuid(), nullable=False),
        sa.Column("tenant_id", sa.String(36), nullable=False, server_default="default"),
        sa.Column("status", sa.String(16), nullable=False, server_default="running"),
        sa.Column("count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("error", sa.Text(), nullable=True),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_siem_export_runs")),
    )
    _idx("ix_siem_export_runs_target_id", "siem_export_runs", ["target_id"])
    _idx("ix_siem_export_runs_tenant_id", "siem_export_runs", ["tenant_id"])
    _create(
        "api_keys",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("tenant_id", sa.String(36), nullable=False, server_default="default"),
        sa.Column("name", sa.String(100), nullable=False),
        sa.Column("prefix", sa.String(24), nullable=False),
        sa.Column("key_hash", sa.String(64), nullable=False),
        sa.Column("scopes", JSON, nullable=False, server_default="[]"),
        sa.Column("created_by_id", sa.Uuid(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_used_at", sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_api_keys")),
    )
    _idx("ix_api_keys_tenant_id", "api_keys", ["tenant_id"])
    _idx("ix_api_keys_prefix", "api_keys", ["prefix"], unique=True)

    # --- Phase 75-76 tenants + SSO ------------------------------------------
    _create(
        "tenants",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("name", sa.String(200), nullable=False),
        sa.Column("active", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_tenants")),
    )
    _create(
        "sso_providers",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("tenant_id", sa.String(36), nullable=False, server_default="default"),
        sa.Column("name", sa.String(64), nullable=False),
        sa.Column("kind", sa.String(16), nullable=False, server_default="oidc"),
        sa.Column("issuer", sa.String(500), nullable=False),
        sa.Column("client_id", sa.String(300), nullable=False),
        sa.Column("client_secret", sa.String(500), nullable=False, server_default=""),
        sa.Column("scopes", sa.String(300), nullable=False, server_default="openid email profile"),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_sso_providers")),
    )
    _idx("ix_sso_providers_tenant_id", "sso_providers", ["tenant_id"])
    _create(
        "sso_states",
        sa.Column("state", sa.String(100), nullable=False),
        sa.Column("tenant_id", sa.String(36), nullable=False, server_default="default"),
        sa.Column("provider_id", sa.Uuid(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("state", name=op.f("pk_sso_states")),
    )

    # --- Phase 77 policy management -----------------------------------------
    _create(
        "host_groups",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("tenant_id", sa.String(36), nullable=False, server_default="default"),
        sa.Column("name", sa.String(100), nullable=False),
        sa.Column("description", sa.Text(), nullable=False, server_default=""),
        sa.Column("match_tags", JSON, nullable=False, server_default="[]"),
        sa.Column("match_os", JSON, nullable=False, server_default="[]"),
        sa.Column("priority", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_host_groups")),
        sa.UniqueConstraint("tenant_id", "name", name="uq_host_groups_tenant_name"),
    )
    _idx("ix_host_groups_tenant_id", "host_groups", ["tenant_id"])
    _create(
        "policy_profiles",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("tenant_id", sa.String(36), nullable=False, server_default="default"),
        sa.Column("name", sa.String(100), nullable=False),
        sa.Column("description", sa.Text(), nullable=False, server_default=""),
        sa.Column("status", sa.String(16), nullable=False, server_default="draft"),
        sa.Column("current_version", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("definition", JSON, nullable=False, server_default="{}"),
        sa.Column("created_by_id", sa.Uuid(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_policy_profiles")),
        sa.UniqueConstraint("tenant_id", "name", name="uq_policy_profiles_tenant_name"),
    )
    _idx("ix_policy_profiles_tenant_id", "policy_profiles", ["tenant_id"])
    _create(
        "policy_profile_versions",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("profile_id", sa.Uuid(), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("definition", JSON, nullable=False, server_default="{}"),
        sa.Column("change_note", sa.String(500), nullable=False, server_default=""),
        sa.Column("created_by_id", sa.Uuid(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_policy_profile_versions")),
        sa.UniqueConstraint("profile_id", "version", name="uq_policy_profile_versions_pair"),
    )
    _idx("ix_policy_profile_versions_profile_id", "policy_profile_versions", ["profile_id"])
    _create(
        "policy_assignments",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("tenant_id", sa.String(36), nullable=False, server_default="default"),
        sa.Column("group_id", sa.Uuid(), nullable=True),
        sa.Column("endpoint_id", sa.Uuid(), nullable=True),
        sa.Column("profile_id", sa.Uuid(), nullable=False),
        sa.Column("priority", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_policy_assignments")),
    )
    _idx("ix_policy_assignments_tenant_id", "policy_assignments", ["tenant_id"])
    _idx("ix_policy_assignments_profile_id", "policy_assignments", ["profile_id"])

    # --- Phase 78-79 compliance + dashboards --------------------------------
    _create(
        "compliance_reports",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("tenant_id", sa.String(36), nullable=False, server_default="default"),
        sa.Column("framework", sa.String(64), nullable=False),
        sa.Column("title", sa.String(300), nullable=False),
        sa.Column("period_start", sa.DateTime(timezone=True), nullable=False),
        sa.Column("period_end", sa.DateTime(timezone=True), nullable=False),
        sa.Column("summary", JSON, nullable=False, server_default="{}"),
        sa.Column("controls", JSON, nullable=False, server_default="[]"),
        sa.Column("markdown", sa.Text(), nullable=False, server_default=""),
        sa.Column("generated_by_id", sa.Uuid(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_compliance_reports")),
    )
    _idx("ix_compliance_reports_tenant_id", "compliance_reports", ["tenant_id"])
    _create(
        "dashboard_reports",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("tenant_id", sa.String(36), nullable=False, server_default="default"),
        sa.Column("kind", sa.String(32), nullable=False),
        sa.Column("period_days", sa.Integer(), nullable=False, server_default="30"),
        sa.Column("payload", JSON, nullable=False, server_default="{}"),
        sa.Column("pdf_path", sa.String(600), nullable=False, server_default=""),
        sa.Column("sha256", sa.String(64), nullable=False, server_default=""),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_dashboard_reports")),
    )
    _idx("ix_dashboard_reports_tenant_id", "dashboard_reports", ["tenant_id"])

    # --- Phase 75: PostgreSQL row-level security (defense in depth) ----------
    if op.get_bind().dialect.name == "postgresql":
        tenant_tables = [
            "users", "endpoints", "events", "alerts", "incidents", "response_policies",
            "response_actions", "audit_logs", "saved_queries", "console_sessions",
            "console_commands", "forensic_collections", "forensic_artifacts",
            "retention_policies", "telemetry_archives", "playbooks", "playbook_runs",
            "notification_channels", "notification_rules", "notification_deliveries",
            "siem_targets", "siem_export_runs", "api_keys", "ticketing_configs",
            "sso_providers", "host_groups", "policy_profiles", "policy_assignments",
            "compliance_reports", "dashboard_reports",
        ]
        for table in tenant_tables:
            op.execute(f'ALTER TABLE "{table}" ENABLE ROW LEVEL SECURITY')
            op.execute(f'DROP POLICY IF EXISTS tenant_isolation ON "{table}"')
            op.execute(
                f'CREATE POLICY tenant_isolation ON "{table}" '
                "USING (NULLIF(current_setting('app.tenant_id', true), '') IS NULL "
                "OR tenant_id = current_setting('app.tenant_id', true)) "
                "WITH CHECK (NULLIF(current_setting('app.tenant_id', true), '') IS NULL "
                "OR tenant_id = current_setting('app.tenant_id', true))"
            )


def downgrade() -> None:
    for table in (
        "dashboard_reports", "compliance_reports", "policy_assignments",
        "policy_profile_versions", "policy_profiles", "host_groups", "sso_states",
        "sso_providers", "tenants", "api_keys", "siem_export_runs",
        "siem_export_cursors", "siem_targets", "ticket_links", "ticketing_configs",
        "notification_deliveries", "notification_rules", "notification_channels",
        "playbook_runs", "playbook_versions", "playbooks", "telemetry_archives",
        "retention_policies", "forensic_artifacts", "forensic_collections",
        "console_commands", "console_sessions", "saved_queries",
    ):
        op.drop_table(table)
    for table, cols in (
        ("audit_logs", ("prev_hash", "entry_hash", "tenant_id")),
        ("response_actions", ("tenant_id",)),
        ("response_policies", ("tenant_id",)),
        ("incidents", ("tenant_id",)),
        ("alerts", ("tenant_id",)),
        ("events", ("tenant_id",)),
        ("endpoints", ("tags", "tenant_id")),
        ("users", ("tenant_id", "is_platform_admin", "mfa_enabled", "mfa_totp_secret",
                   "mfa_recovery_hashes", "sso_provider", "sso_subject")),
    ):
        existing = _columns(table)
        for col in cols:
            if col in existing:
                op.drop_column(table, col)
