"""Phases 37-58: agent policy/updates/uninstall, detection engineering, threat intel,
enrichment cache, behavior baselines, software inventory, vulnerabilities, sandbox.

Revision ID: 0005_phases_37_58
Revises: 0004_jobs_rate_limits
Create Date: 2026-12-18
"""
from __future__ import annotations

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy import Text
from sqlalchemy.dialects import postgresql

revision: str = "0005_phases_37_58"
down_revision: Union[str, None] = "0004_jobs_rate_limits"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

JSON = sa.JSON().with_variant(postgresql.JSONB(astext_type=Text()), "postgresql")


def upgrade() -> None:
    op.create_table('agent_update_manifests',
    sa.Column('id', sa.Uuid(), nullable=False),
    sa.Column('version', sa.String(length=64), nullable=False),
    sa.Column('manifest', sa.JSON().with_variant(postgresql.JSONB(astext_type=Text()), 'postgresql'), nullable=False),
    sa.Column('package_path', sa.String(length=500), nullable=False),
    sa.Column('active', sa.Boolean(), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_agent_update_manifests'))
    )
    op.create_table('enrichment_cache',
    sa.Column('key', sa.String(length=300), nullable=False),
    sa.Column('data', sa.JSON().with_variant(postgresql.JSONB(astext_type=Text()), 'postgresql'), nullable=False),
    sa.Column('expires_at', sa.DateTime(timezone=True), nullable=False),
    sa.PrimaryKeyConstraint('key', name=op.f('pk_enrichment_cache'))
    )
    op.create_table('intel_feeds',
    sa.Column('id', sa.Uuid(), nullable=False),
    sa.Column('name', sa.String(length=100), nullable=False),
    sa.Column('url', sa.String(length=1000), nullable=False),
    sa.Column('format', sa.String(length=16), nullable=False),
    sa.Column('default_type', sa.String(length=16), nullable=True),
    sa.Column('confidence', sa.Integer(), nullable=False),
    sa.Column('ttl_days', sa.Integer(), nullable=False),
    sa.Column('enabled', sa.Boolean(), nullable=False),
    sa.Column('interval_hours', sa.Integer(), nullable=False),
    sa.Column('last_fetched_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('last_status', sa.String(length=200), nullable=False),
    sa.Column('last_count', sa.Integer(), nullable=False),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_intel_feeds')),
    sa.UniqueConstraint('name', name=op.f('uq_intel_feeds_name'))
    )
    op.create_table('iocs',
    sa.Column('id', sa.Uuid(), nullable=False),
    sa.Column('type', sa.String(length=16), nullable=False),
    sa.Column('value', sa.String(length=1000), nullable=False),
    sa.Column('source', sa.String(length=100), nullable=False),
    sa.Column('confidence', sa.Integer(), nullable=False),
    sa.Column('severity', sa.String(length=16), nullable=False),
    sa.Column('description', sa.String(length=500), nullable=False),
    sa.Column('expires_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('last_seen_in_feed', sa.DateTime(timezone=True), nullable=False),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_iocs')),
    sa.UniqueConstraint('type', 'value', 'source', name='uq_iocs_type_value_source')
    )
    op.create_index('ix_iocs_type_value', 'iocs', ['type', 'value'], unique=False)
    op.create_table('agent_policies',
    sa.Column('id', sa.String(length=64), nullable=False),
    sa.Column('version', sa.Integer(), nullable=False),
    sa.Column('definition', sa.JSON().with_variant(postgresql.JSONB(astext_type=Text()), 'postgresql'), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('updated_by_id', sa.Uuid(), nullable=True),
    sa.ForeignKeyConstraint(['updated_by_id'], ['users.id'], name=op.f('fk_agent_policies_updated_by_id_users'), ondelete='SET NULL'),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_agent_policies'))
    )
    op.create_table('behavior_baselines',
    sa.Column('id', sa.Uuid(), nullable=False),
    sa.Column('endpoint_id', sa.Uuid(), nullable=False),
    sa.Column('kind', sa.String(length=32), nullable=False),
    sa.Column('value', sa.String(length=300), nullable=False),
    sa.Column('count', sa.Integer(), nullable=False),
    sa.Column('first_seen', sa.DateTime(timezone=True), nullable=False),
    sa.Column('last_seen', sa.DateTime(timezone=True), nullable=False),
    sa.ForeignKeyConstraint(['endpoint_id'], ['endpoints.id'], name=op.f('fk_behavior_baselines_endpoint_id_endpoints'), ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_behavior_baselines')),
    sa.UniqueConstraint('endpoint_id', 'kind', 'value', name='uq_baselines_endpoint_kind_value')
    )
    op.create_table('detection_rules',
    sa.Column('id', sa.String(length=100), nullable=False),
    sa.Column('name', sa.String(length=200), nullable=False),
    sa.Column('version', sa.Integer(), nullable=False),
    sa.Column('status', sa.String(length=16), nullable=False),
    sa.Column('source', sa.String(length=16), nullable=False),
    sa.Column('definition', sa.JSON().with_variant(postgresql.JSONB(astext_type=Text()), 'postgresql'), nullable=False),
    sa.Column('sigma_yaml', sa.Text(), nullable=True),
    sa.Column('tests', sa.JSON().with_variant(postgresql.JSONB(astext_type=Text()), 'postgresql'), nullable=False),
    sa.Column('created_by_id', sa.Uuid(), nullable=True),
    sa.Column('approved_by_id', sa.Uuid(), nullable=True),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
    sa.ForeignKeyConstraint(['approved_by_id'], ['users.id'], name=op.f('fk_detection_rules_approved_by_id_users'), ondelete='SET NULL'),
    sa.ForeignKeyConstraint(['created_by_id'], ['users.id'], name=op.f('fk_detection_rules_created_by_id_users'), ondelete='SET NULL'),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_detection_rules'))
    )
    op.create_table('software_items',
    sa.Column('id', sa.Uuid(), nullable=False),
    sa.Column('endpoint_id', sa.Uuid(), nullable=False),
    sa.Column('name', sa.String(length=200), nullable=False),
    sa.Column('version', sa.String(length=64), nullable=False),
    sa.Column('vendor', sa.String(length=100), nullable=False),
    sa.Column('ecosystem', sa.String(length=64), nullable=False),
    sa.Column('snapshot_id', sa.String(length=64), nullable=False),
    sa.Column('seen_at', sa.DateTime(timezone=True), nullable=False),
    sa.ForeignKeyConstraint(['endpoint_id'], ['endpoints.id'], name=op.f('fk_software_items_endpoint_id_endpoints'), ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_software_items')),
    sa.UniqueConstraint('endpoint_id', 'name', 'version', name='uq_software_endpoint_name_version')
    )
    op.create_index(op.f('ix_software_items_endpoint_id'), 'software_items', ['endpoint_id'], unique=False)
    op.create_table('suppressions',
    sa.Column('id', sa.Uuid(), nullable=False),
    sa.Column('rule_id', sa.String(length=100), nullable=True),
    sa.Column('endpoint_id', sa.Uuid(), nullable=True),
    sa.Column('match', sa.JSON().with_variant(postgresql.JSONB(astext_type=Text()), 'postgresql'), nullable=False),
    sa.Column('reason', sa.String(length=500), nullable=False),
    sa.Column('expires_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('hit_count', sa.Integer(), nullable=False),
    sa.Column('created_by_id', sa.Uuid(), nullable=True),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.ForeignKeyConstraint(['created_by_id'], ['users.id'], name=op.f('fk_suppressions_created_by_id_users'), ondelete='SET NULL'),
    sa.ForeignKeyConstraint(['endpoint_id'], ['endpoints.id'], name=op.f('fk_suppressions_endpoint_id_endpoints'), ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_suppressions'))
    )
    op.create_index(op.f('ix_suppressions_rule_id'), 'suppressions', ['rule_id'], unique=False)
    op.create_table('uninstall_tokens',
    sa.Column('id', sa.Uuid(), nullable=False),
    sa.Column('endpoint_id', sa.Uuid(), nullable=False),
    sa.Column('token_hash', sa.String(length=64), nullable=False),
    sa.Column('created_by_id', sa.Uuid(), nullable=True),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('expires_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('used_at', sa.DateTime(timezone=True), nullable=True),
    sa.ForeignKeyConstraint(['created_by_id'], ['users.id'], name=op.f('fk_uninstall_tokens_created_by_id_users'), ondelete='SET NULL'),
    sa.ForeignKeyConstraint(['endpoint_id'], ['endpoints.id'], name=op.f('fk_uninstall_tokens_endpoint_id_endpoints'), ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_uninstall_tokens')),
    sa.UniqueConstraint('token_hash', name=op.f('uq_uninstall_tokens_token_hash'))
    )
    op.create_index(op.f('ix_uninstall_tokens_endpoint_id'), 'uninstall_tokens', ['endpoint_id'], unique=False)
    op.create_table('vulnerabilities',
    sa.Column('id', sa.Uuid(), nullable=False),
    sa.Column('endpoint_id', sa.Uuid(), nullable=False),
    sa.Column('software_name', sa.String(length=200), nullable=False),
    sa.Column('software_version', sa.String(length=64), nullable=False),
    sa.Column('vuln_id', sa.String(length=100), nullable=False),
    sa.Column('aliases', sa.JSON().with_variant(postgresql.JSONB(astext_type=Text()), 'postgresql'), nullable=False),
    sa.Column('summary', sa.Text(), nullable=False),
    sa.Column('severity', sa.String(length=16), nullable=False),
    sa.Column('cvss', sa.Float(), nullable=True),
    sa.Column('source', sa.String(length=32), nullable=False),
    sa.Column('first_seen', sa.DateTime(timezone=True), nullable=False),
    sa.Column('last_seen', sa.DateTime(timezone=True), nullable=False),
    sa.ForeignKeyConstraint(['endpoint_id'], ['endpoints.id'], name=op.f('fk_vulnerabilities_endpoint_id_endpoints'), ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_vulnerabilities')),
    sa.UniqueConstraint('endpoint_id', 'vuln_id', 'software_name', 'software_version', name='uq_vulns_endpoint_vuln_sw')
    )
    op.create_index(op.f('ix_vulnerabilities_endpoint_id'), 'vulnerabilities', ['endpoint_id'], unique=False)
    op.create_table('detection_rule_versions',
    sa.Column('id', sa.Uuid(), nullable=False),
    sa.Column('rule_id', sa.String(length=100), nullable=False),
    sa.Column('version', sa.Integer(), nullable=False),
    sa.Column('status', sa.String(length=16), nullable=False),
    sa.Column('definition', sa.JSON().with_variant(postgresql.JSONB(astext_type=Text()), 'postgresql'), nullable=False),
    sa.Column('sigma_yaml', sa.Text(), nullable=True),
    sa.Column('change_note', sa.String(length=500), nullable=False),
    sa.Column('changed_by_id', sa.Uuid(), nullable=True),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.ForeignKeyConstraint(['changed_by_id'], ['users.id'], name=op.f('fk_detection_rule_versions_changed_by_id_users'), ondelete='SET NULL'),
    sa.ForeignKeyConstraint(['rule_id'], ['detection_rules.id'], name=op.f('fk_detection_rule_versions_rule_id_detection_rules'), ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_detection_rule_versions')),
    sa.UniqueConstraint('rule_id', 'version', name='uq_rule_versions_rule_version')
    )
    op.create_index(op.f('ix_detection_rule_versions_rule_id'), 'detection_rule_versions', ['rule_id'], unique=False)
    op.create_table('sandbox_submissions',
    sa.Column('id', sa.Uuid(), nullable=False),
    sa.Column('alert_id', sa.Uuid(), nullable=True),
    sa.Column('sha256', sa.String(length=64), nullable=False),
    sa.Column('provider', sa.String(length=32), nullable=False),
    sa.Column('status', sa.String(length=24), nullable=False),
    sa.Column('verdict', sa.String(length=32), nullable=True),
    sa.Column('score', sa.Integer(), nullable=True),
    sa.Column('details', sa.JSON().with_variant(postgresql.JSONB(astext_type=Text()), 'postgresql'), nullable=False),
    sa.Column('requested_by_id', sa.Uuid(), nullable=True),
    sa.Column('approved_by_id', sa.Uuid(), nullable=True),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
    sa.ForeignKeyConstraint(['alert_id'], ['alerts.id'], name=op.f('fk_sandbox_submissions_alert_id_alerts'), ondelete='SET NULL'),
    sa.ForeignKeyConstraint(['approved_by_id'], ['users.id'], name=op.f('fk_sandbox_submissions_approved_by_id_users'), ondelete='SET NULL'),
    sa.ForeignKeyConstraint(['requested_by_id'], ['users.id'], name=op.f('fk_sandbox_submissions_requested_by_id_users'), ondelete='SET NULL'),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_sandbox_submissions'))
    )
    op.create_index(op.f('ix_sandbox_submissions_alert_id'), 'sandbox_submissions', ['alert_id'], unique=False)
    op.create_index(op.f('ix_sandbox_submissions_sha256'), 'sandbox_submissions', ['sha256'], unique=False)
    op.execute("""
        DO $$
        BEGIN
            BEGIN
                ALTER TABLE alerts ADD CONSTRAINT uq_alerts_detection_id UNIQUE (detection_id);
            EXCEPTION WHEN OTHERS THEN NULL;
            END;
            BEGIN
                ALTER TABLE response_actions ADD CONSTRAINT uq_response_actions_execution_result_id UNIQUE (execution_result_id);
            EXCEPTION WHEN OTHERS THEN NULL;
            END;
        END $$;
    """)
    op.add_column("endpoint_health", sa.Column("integrity", JSON, nullable=False, server_default="{}"))
    op.add_column("endpoint_health", sa.Column("resources", JSON, nullable=False, server_default="{}"))


def downgrade() -> None:
    op.drop_column("endpoint_health", "resources")
    op.drop_column("endpoint_health", "integrity")
    op.drop_index(op.f('ix_sandbox_submissions_sha256'), table_name='sandbox_submissions')
    op.drop_index(op.f('ix_sandbox_submissions_alert_id'), table_name='sandbox_submissions')
    op.drop_index(op.f('ix_detection_rule_versions_rule_id'), table_name='detection_rule_versions')
    op.drop_index(op.f('ix_vulnerabilities_endpoint_id'), table_name='vulnerabilities')
    op.drop_index(op.f('ix_uninstall_tokens_endpoint_id'), table_name='uninstall_tokens')
    op.drop_index(op.f('ix_suppressions_rule_id'), table_name='suppressions')
    op.drop_index(op.f('ix_software_items_endpoint_id'), table_name='software_items')
    op.drop_index('ix_iocs_type_value', table_name='iocs')
    op.drop_table('sandbox_submissions')
    op.drop_table('detection_rule_versions')
    op.drop_table('vulnerabilities')
    op.drop_table('uninstall_tokens')
    op.drop_table('suppressions')
    op.drop_table('software_items')
    op.drop_table('detection_rules')
    op.drop_table('behavior_baselines')
    op.drop_table('agent_policies')
    op.drop_table('iocs')
    op.drop_table('intel_feeds')
    op.drop_table('enrichment_cache')
    op.drop_table('agent_update_manifests')
