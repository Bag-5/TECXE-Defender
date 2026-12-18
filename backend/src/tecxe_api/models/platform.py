"""Phases 37-58 models: agent policy/updates/uninstall, detection engineering,
threat intel, enrichment cache, baselines, software inventory, vulnerabilities,
sandbox submissions."""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import Boolean, Float, ForeignKey, Index, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from tecxe_api.db.base import Base, JsonType, UtcDateTime, utcnow

RULE_STATUSES = ("draft", "shadow", "active", "disabled")
IOC_TYPES = ("sha256", "sha1", "md5", "ipv4", "ipv6", "domain", "url")


# ----------------------------------------------------------------- Phases 37/38/44
class AgentPolicy(Base):
    __tablename__ = "agent_policies"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)  # "default"
    version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    definition: Mapped[dict] = mapped_column(JsonType, nullable=False, default=dict)
    updated_at: Mapped[datetime] = mapped_column(UtcDateTime, nullable=False, default=utcnow)
    updated_by_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)


class AgentUpdateManifest(Base):
    __tablename__ = "agent_update_manifests"

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    version: Mapped[str] = mapped_column(String(64), nullable=False)
    manifest: Mapped[dict] = mapped_column(JsonType, nullable=False)
    package_path: Mapped[str] = mapped_column(String(500), nullable=False, default="")
    active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    created_at: Mapped[datetime] = mapped_column(UtcDateTime, nullable=False, default=utcnow)


class UninstallToken(Base):
    __tablename__ = "uninstall_tokens"

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    endpoint_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("endpoints.id", ondelete="CASCADE"), nullable=False, index=True)
    token_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    created_by_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(UtcDateTime, nullable=False, default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(UtcDateTime, nullable=False)
    used_at: Mapped[datetime | None] = mapped_column(UtcDateTime, nullable=True)


# ----------------------------------------------------------------- Phases 45/50/52
class DetectionRule(Base):
    """Custom or overridden rule. A row whose id matches a built-in rule overrides its status."""

    __tablename__ = "detection_rules"

    id: Mapped[str] = mapped_column(String(100), primary_key=True)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="draft")
    source: Mapped[str] = mapped_column(String(16), nullable=False, default="native")  # native | sigma | builtin
    definition: Mapped[dict] = mapped_column(JsonType, nullable=False, default=dict)
    sigma_yaml: Mapped[str | None] = mapped_column(Text, nullable=True)
    tests: Mapped[list] = mapped_column(JsonType, nullable=False, default=list)
    created_by_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    approved_by_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(UtcDateTime, nullable=False, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(UtcDateTime, nullable=False, default=utcnow)


class DetectionRuleVersion(Base):
    __tablename__ = "detection_rule_versions"
    __table_args__ = (UniqueConstraint("rule_id", "version", name="uq_rule_versions_rule_version"),)

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    rule_id: Mapped[str] = mapped_column(ForeignKey("detection_rules.id", ondelete="CASCADE"), nullable=False, index=True)
    version: Mapped[int] = mapped_column(Integer, nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False)
    definition: Mapped[dict] = mapped_column(JsonType, nullable=False, default=dict)
    sigma_yaml: Mapped[str | None] = mapped_column(Text, nullable=True)
    change_note: Mapped[str] = mapped_column(String(500), nullable=False, default="")
    changed_by_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(UtcDateTime, nullable=False, default=utcnow)


class Suppression(Base):
    __tablename__ = "suppressions"

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    rule_id: Mapped[str | None] = mapped_column(String(100), nullable=True, index=True)
    endpoint_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("endpoints.id", ondelete="CASCADE"), nullable=True)
    match: Mapped[dict] = mapped_column(JsonType, nullable=False, default=dict)  # payload field -> exact value
    reason: Mapped[str] = mapped_column(String(500), nullable=False)
    expires_at: Mapped[datetime | None] = mapped_column(UtcDateTime, nullable=True)
    hit_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    created_by_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(UtcDateTime, nullable=False, default=utcnow)


# ----------------------------------------------------------------- Phase 49
class BehaviorBaseline(Base):
    __tablename__ = "behavior_baselines"
    __table_args__ = (UniqueConstraint("endpoint_id", "kind", "value", name="uq_baselines_endpoint_kind_value"),)

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    endpoint_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("endpoints.id", ondelete="CASCADE"), nullable=False)
    kind: Mapped[str] = mapped_column(String(32), nullable=False)  # process | destination | login_hour
    value: Mapped[str] = mapped_column(String(300), nullable=False)
    count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    first_seen: Mapped[datetime] = mapped_column(UtcDateTime, nullable=False, default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(UtcDateTime, nullable=False, default=utcnow)


# ----------------------------------------------------------------- Phases 54-56
class IntelFeed(Base):
    __tablename__ = "intel_feeds"

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    name: Mapped[str] = mapped_column(String(100), nullable=False, unique=True)
    url: Mapped[str] = mapped_column(String(1000), nullable=False)
    format: Mapped[str] = mapped_column(String(16), nullable=False)  # txt | csv | stix
    default_type: Mapped[str | None] = mapped_column(String(16), nullable=True)
    confidence: Mapped[int] = mapped_column(Integer, nullable=False, default=70)
    ttl_days: Mapped[int] = mapped_column(Integer, nullable=False, default=30)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    interval_hours: Mapped[int] = mapped_column(Integer, nullable=False, default=12)
    last_fetched_at: Mapped[datetime | None] = mapped_column(UtcDateTime, nullable=True)
    last_status: Mapped[str] = mapped_column(String(200), nullable=False, default="never fetched")
    last_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)


class Ioc(Base):
    __tablename__ = "iocs"
    __table_args__ = (
        UniqueConstraint("type", "value", "source", name="uq_iocs_type_value_source"),
        Index("ix_iocs_type_value", "type", "value"),
    )

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    type: Mapped[str] = mapped_column(String(16), nullable=False)
    value: Mapped[str] = mapped_column(String(1000), nullable=False)
    source: Mapped[str] = mapped_column(String(100), nullable=False)
    confidence: Mapped[int] = mapped_column(Integer, nullable=False, default=70)
    severity: Mapped[str] = mapped_column(String(16), nullable=False, default="high")
    description: Mapped[str] = mapped_column(String(500), nullable=False, default="")
    expires_at: Mapped[datetime | None] = mapped_column(UtcDateTime, nullable=True)
    created_at: Mapped[datetime] = mapped_column(UtcDateTime, nullable=False, default=utcnow)
    last_seen_in_feed: Mapped[datetime] = mapped_column(UtcDateTime, nullable=False, default=utcnow)


class EnrichmentCache(Base):
    __tablename__ = "enrichment_cache"

    key: Mapped[str] = mapped_column(String(300), primary_key=True)
    data: Mapped[dict] = mapped_column(JsonType, nullable=False, default=dict)
    expires_at: Mapped[datetime] = mapped_column(UtcDateTime, nullable=False)


# ----------------------------------------------------------------- Phase 57
class SoftwareItem(Base):
    __tablename__ = "software_items"
    __table_args__ = (UniqueConstraint("endpoint_id", "name", "version", name="uq_software_endpoint_name_version"),)

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    endpoint_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("endpoints.id", ondelete="CASCADE"), nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    version: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    vendor: Mapped[str] = mapped_column(String(100), nullable=False, default="")
    ecosystem: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    snapshot_id: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    seen_at: Mapped[datetime] = mapped_column(UtcDateTime, nullable=False, default=utcnow)


class Vulnerability(Base):
    __tablename__ = "vulnerabilities"
    __table_args__ = (
        UniqueConstraint("endpoint_id", "vuln_id", "software_name", "software_version", name="uq_vulns_endpoint_vuln_sw"),
    )

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    endpoint_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("endpoints.id", ondelete="CASCADE"), nullable=False, index=True)
    software_name: Mapped[str] = mapped_column(String(200), nullable=False)
    software_version: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    vuln_id: Mapped[str] = mapped_column(String(100), nullable=False)
    aliases: Mapped[list] = mapped_column(JsonType, nullable=False, default=list)
    summary: Mapped[str] = mapped_column(Text, nullable=False, default="")
    severity: Mapped[str] = mapped_column(String(16), nullable=False, default="medium")
    cvss: Mapped[float | None] = mapped_column(Float, nullable=True)
    source: Mapped[str] = mapped_column(String(32), nullable=False, default="osv")
    first_seen: Mapped[datetime] = mapped_column(UtcDateTime, nullable=False, default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(UtcDateTime, nullable=False, default=utcnow)


# ----------------------------------------------------------------- Phase 58
class SandboxSubmission(Base):
    __tablename__ = "sandbox_submissions"

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    alert_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("alerts.id", ondelete="SET NULL"), nullable=True, index=True)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    provider: Mapped[str] = mapped_column(String(32), nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="pending_approval")
    verdict: Mapped[str | None] = mapped_column(String(32), nullable=True)
    score: Mapped[int | None] = mapped_column(Integer, nullable=True)
    details: Mapped[dict] = mapped_column(JsonType, nullable=False, default=dict)
    requested_by_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    approved_by_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(UtcDateTime, nullable=False, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(UtcDateTime, nullable=False, default=utcnow)
