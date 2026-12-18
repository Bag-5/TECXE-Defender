"""Phase 77: policy management - host groups, versioned policy profiles, and
group/tag based assignment resolved for each endpoint.

Resolution order for an endpoint:
1. Profiles assigned directly to the endpoint (priority ascending; higher wins).
2. Profiles assigned to host groups whose match rules cover the endpoint.
3. No assignment -> empty resolved policy.

Later (higher priority) profiles override top-level definition keys. Lists are
replaced, not merged, so an admin always knows the effective value.
"""

from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from tecxe_api.core.errors import BadRequestError, ConflictError, NotFoundError
from tecxe_api.db.base import utcnow
from tecxe_api.models import Endpoint, HostGroup, PolicyAssignment, PolicyProfile, PolicyProfileVersion
from tecxe_api.services.audit import record_audit

PROFILE_STATUSES = ("draft", "active", "disabled")
MAX_MATCH_VALUES = 30
MAX_DEFINITION_KEYS = 40


def _clean_str_list(values: Any, label: str) -> list[str]:
    if values is None:
        return []
    if not isinstance(values, list) or len(values) > MAX_MATCH_VALUES:
        raise BadRequestError(f"{label} must be a list of at most {MAX_MATCH_VALUES} strings.")
    clean: list[str] = []
    for value in values:
        text = str(value).strip()[:80]
        if text and text not in clean:
            clean.append(text)
    return clean


def validate_definition(definition: Any) -> dict[str, Any]:
    if definition is None:
        return {}
    if not isinstance(definition, dict):
        raise BadRequestError("Policy definition must be an object.")
    if len(definition) > MAX_DEFINITION_KEYS:
        raise BadRequestError(f"Policy definition is limited to {MAX_DEFINITION_KEYS} keys.")
    clean: dict[str, Any] = {}
    for key, value in definition.items():
        name = str(key).strip()
        if not name or len(name) > 64 or not all(ch.isalnum() or ch in "_-" for ch in name):
            raise BadRequestError("Invalid policy definition key.", details={"key": name[:64]})
        clean[name] = value
    return clean


# --- Host groups --------------------------------------------------------------


def group_for_tenant(db: Session, group_id: uuid.UUID, tenant_id: str) -> HostGroup:
    row = db.get(HostGroup, group_id)
    if row is None or row.tenant_id != tenant_id:
        raise NotFoundError("Host group was not found.")
    return row


def create_group(
    db: Session, *, tenant_id: str, actor: Any, name: str, description: str,
    match_tags: list[str], match_os: list[str], priority: int, ip_address: str | None,
) -> HostGroup:
    name = name.strip()[:100]
    if not name:
        raise BadRequestError("Host group name is required.")
    if db.scalar(select(HostGroup).where(HostGroup.tenant_id == tenant_id, HostGroup.name == name)) is not None:
        raise ConflictError("A host group with that name already exists.")
    row = HostGroup(
        tenant_id=tenant_id, name=name, description=description[:1000],
        match_tags=_clean_str_list(match_tags, "match_tags"),
        match_os=_clean_str_list(match_os, "match_os"),
        priority=max(-1000, min(1000, int(priority))), created_at=utcnow(),
    )
    db.add(row)
    db.flush()
    record_audit(
        db, actor_type="user", actor_id=str(getattr(actor, "id", "system")), action="group.created",
        target_type="host_group", target_id=str(row.id), ip_address=ip_address,
        details={"name": name}, user_id=getattr(actor, "id", None), tenant_id=tenant_id,
    )
    db.commit()
    db.refresh(row)
    return row


def update_group(
    db: Session, *, group: HostGroup, actor: Any, name: str | None, description: str | None,
    match_tags: list[str] | None, match_os: list[str] | None, priority: int | None, ip_address: str | None,
) -> HostGroup:
    if name is not None:
        name = name.strip()[:100]
        if not name:
            raise BadRequestError("Host group name is required.")
        if group.name != name and db.scalar(
            select(HostGroup).where(HostGroup.tenant_id == group.tenant_id, HostGroup.name == name)
        ) is not None:
            raise ConflictError("A host group with that name already exists.")
        group.name = name
    if description is not None:
        group.description = description[:1000]
    if match_tags is not None:
        group.match_tags = _clean_str_list(match_tags, "match_tags")
    if match_os is not None:
        group.match_os = _clean_str_list(match_os, "match_os")
    if priority is not None:
        group.priority = max(-1000, min(1000, int(priority)))
    record_audit(
        db, actor_type="user", actor_id=str(getattr(actor, "id", "system")), action="group.updated",
        target_type="host_group", target_id=str(group.id), ip_address=ip_address,
        user_id=getattr(actor, "id", None), tenant_id=group.tenant_id,
    )
    db.commit()
    db.refresh(group)
    return group


def delete_group(db: Session, *, group: HostGroup, actor: Any, ip_address: str | None) -> None:
    for assignment in db.scalars(select(PolicyAssignment).where(PolicyAssignment.group_id == group.id)).all():
        db.delete(assignment)
    record_audit(
        db, actor_type="user", actor_id=str(getattr(actor, "id", "system")), action="group.deleted",
        target_type="host_group", target_id=str(group.id), ip_address=ip_address,
        details={"name": group.name}, user_id=getattr(actor, "id", None), tenant_id=group.tenant_id,
    )
    db.delete(group)
    db.commit()


def group_matches_endpoint(group: HostGroup, endpoint: Endpoint) -> bool:
    tags = [str(t).lower() for t in (endpoint.tags or [])]
    wanted_tags = [str(t).lower() for t in (group.match_tags or [])]
    if wanted_tags and not all(tag in tags for tag in wanted_tags):
        return False
    wanted_os = [str(o).lower() for o in (group.match_os or [])]
    if wanted_os:
        os_name = (endpoint.os_name or "").lower()
        if not any(os_name == o or os_name.startswith(o) for o in wanted_os):
            return False
    return True


# --- Profiles -----------------------------------------------------------------


def validate_profile_definition(definition: Any) -> dict[str, Any]:
    """Profiles can contribute collector, detection, and response controls."""
    clean = validate_definition(definition)
    if "collectors" in clean and not isinstance(clean["collectors"], (dict, list)):
        raise BadRequestError("'collectors' must be an object or list.")
    if "response" in clean and not isinstance(clean["response"], dict):
        raise BadRequestError("'response' must be an object.")
    if "exclusions" in clean and not isinstance(clean["exclusions"], list):
        raise BadRequestError("'exclusions' must be a list.")
    return clean


def profile_for_tenant(db: Session, profile_id: uuid.UUID, tenant_id: str) -> PolicyProfile:
    row = db.get(PolicyProfile, profile_id)
    if row is None or row.tenant_id != tenant_id:
        raise NotFoundError("Policy profile was not found.")
    return row


def create_profile(
    db: Session, *, tenant_id: str, actor: Any, name: str, description: str,
    definition: dict[str, Any] | None, ip_address: str | None,
) -> PolicyProfile:
    name = name.strip()[:100]
    if not name:
        raise BadRequestError("Policy profile name is required.")
    if db.scalar(select(PolicyProfile).where(PolicyProfile.tenant_id == tenant_id, PolicyProfile.name == name)) is not None:
        raise ConflictError("A policy profile with that name already exists.")
    clean = validate_profile_definition(definition or {})
    now = utcnow()
    row = PolicyProfile(
        tenant_id=tenant_id, name=name, description=description[:1000], status="draft",
        current_version=1, definition=clean, created_by_id=getattr(actor, "id", None),
        created_at=now, updated_at=now,
    )
    db.add(row)
    db.flush()
    db.add(
        PolicyProfileVersion(
            profile_id=row.id, version=1, definition=clean, change_note="initial version",
            created_by_id=getattr(actor, "id", None),
        )
    )
    record_audit(
        db, actor_type="user", actor_id=str(getattr(actor, "id", "system")), action="policy_profile.created",
        target_type="policy_profile", target_id=str(row.id), ip_address=ip_address,
        details={"name": name}, user_id=getattr(actor, "id", None), tenant_id=tenant_id,
    )
    db.commit()
    db.refresh(row)
    return row


def update_profile(
    db: Session, *, profile: PolicyProfile, actor: Any, description: str | None,
    definition: dict[str, Any] | None, change_note: str, ip_address: str | None,
) -> PolicyProfile:
    if description is not None:
        profile.description = description[:1000]
    if definition is not None:
        clean = validate_profile_definition(definition)
        profile.current_version += 1
        profile.definition = clean
        profile.status = "draft"
        db.add(
            PolicyProfileVersion(
                profile_id=profile.id, version=profile.current_version, definition=clean,
                change_note=change_note[:500], created_by_id=getattr(actor, "id", None),
            )
        )
    profile.updated_at = utcnow()
    record_audit(
        db, actor_type="user", actor_id=str(getattr(actor, "id", "system")), action="policy_profile.updated",
        target_type="policy_profile", target_id=str(profile.id), ip_address=ip_address,
        details={"version": profile.current_version, "change_note": change_note[:200]},
        user_id=getattr(actor, "id", None), tenant_id=profile.tenant_id,
    )
    db.commit()
    db.refresh(profile)
    return profile


def set_profile_status(
    db: Session, *, profile: PolicyProfile, actor: Any, status: str, ip_address: str | None
) -> PolicyProfile:
    if status not in PROFILE_STATUSES:
        raise BadRequestError("Unsupported profile status.", details={"allowed": list(PROFILE_STATUSES)})
    profile.status = status
    profile.updated_at = utcnow()
    record_audit(
        db, actor_type="user", actor_id=str(getattr(actor, "id", "system")), action="policy_profile.status_changed",
        target_type="policy_profile", target_id=str(profile.id), ip_address=ip_address,
        details={"status": status}, user_id=getattr(actor, "id", None), tenant_id=profile.tenant_id,
    )
    db.commit()
    db.refresh(profile)
    return profile


def create_assignment(
    db: Session, *, tenant_id: str, actor: Any, profile_id: uuid.UUID, group_id: uuid.UUID | None,
    endpoint_id: uuid.UUID | None, priority: int, ip_address: str | None,
) -> PolicyAssignment:
    profile = profile_for_tenant(db, profile_id, tenant_id)
    if profile.status != "active":
        raise ConflictError("Only active policy profiles can be assigned.", details={"status": profile.status})
    if (group_id is None) == (endpoint_id is None):
        raise BadRequestError("Assignment requires exactly one of group_id or endpoint_id.")
    if group_id is not None:
        group_for_tenant(db, group_id, tenant_id)
        existing = db.scalar(
            select(PolicyAssignment).where(
                PolicyAssignment.tenant_id == tenant_id, PolicyAssignment.group_id == group_id,
                PolicyAssignment.profile_id == profile_id,
            )
        )
    else:
        endpoint = db.get(Endpoint, endpoint_id)
        if endpoint is None or endpoint.tenant_id != tenant_id:
            raise NotFoundError("Endpoint was not found.")
        existing = db.scalar(
            select(PolicyAssignment).where(
                PolicyAssignment.tenant_id == tenant_id, PolicyAssignment.endpoint_id == endpoint_id,
                PolicyAssignment.profile_id == profile_id,
            )
        )
    if existing is not None:
        raise ConflictError("That profile is already assigned to the target.")
    row = PolicyAssignment(
        tenant_id=tenant_id, profile_id=profile_id, group_id=group_id, endpoint_id=endpoint_id,
        priority=max(-1000, min(1000, int(priority))), created_at=utcnow(),
    )
    db.add(row)
    db.flush()
    record_audit(
        db, actor_type="user", actor_id=str(getattr(actor, "id", "system")), action="policy_profile.assigned",
        target_type="policy_assignment", target_id=str(row.id), ip_address=ip_address,
        details={
            "profile_id": str(profile_id),
            "group_id": str(group_id) if group_id else None,
            "endpoint_id": str(endpoint_id) if endpoint_id else None,
        },
        user_id=getattr(actor, "id", None), tenant_id=tenant_id,
    )
    db.commit()
    db.refresh(row)
    return row


def delete_assignment(db: Session, *, assignment: PolicyAssignment, actor: Any, ip_address: str | None) -> None:
    record_audit(
        db, actor_type="user", actor_id=str(getattr(actor, "id", "system")), action="policy_profile.unassigned",
        target_type="policy_assignment", target_id=str(assignment.id), ip_address=ip_address,
        details={"profile_id": str(assignment.profile_id)},
        user_id=getattr(actor, "id", None), tenant_id=assignment.tenant_id,
    )
    db.delete(assignment)
    db.commit()


def resolve_for_endpoint(db: Session, endpoint: Endpoint) -> dict[str, Any]:
    """Compute the effective policy for one endpoint from active profiles."""
    tenant_id = endpoint.tenant_id or "default"
    assignments = list(
        db.scalars(select(PolicyAssignment).where(PolicyAssignment.tenant_id == tenant_id)).all()
    )
    groups_by_id: dict[uuid.UUID, HostGroup] = {}
    for group in db.scalars(select(HostGroup).where(HostGroup.tenant_id == tenant_id)).all():
        groups_by_id[group.id] = group
    applicable: list[tuple[int, int, PolicyAssignment]] = []
    for assignment in assignments:
        if assignment.endpoint_id is not None:
            if assignment.endpoint_id != endpoint.id:
                continue
            applicable.append((assignment.priority, 1, assignment))
        elif assignment.group_id is not None:
            group = groups_by_id.get(assignment.group_id)
            if group is None or not group_matches_endpoint(group, endpoint):
                continue
            applicable.append((assignment.priority, group.priority, assignment))
    applicable.sort(key=lambda item: (item[0], item[1], str(item[2].profile_id)))
    resolved: dict[str, Any] = {}
    applied: list[dict[str, Any]] = []
    for _, _, assignment in applicable:
        profile = db.get(PolicyProfile, assignment.profile_id)
        if profile is None or profile.tenant_id != tenant_id or profile.status != "active":
            continue
        for key, value in (profile.definition or {}).items():
            resolved[key] = value
        applied.append(
            {
                "profile_id": str(profile.id),
                "name": profile.name,
                "version": profile.current_version,
                "assignment_id": str(assignment.id),
                "priority": assignment.priority,
            }
        )
    return {"endpoint_id": str(endpoint.id), "tenant_id": tenant_id, "profiles": applied, "policy": resolved}


def validate_assignment_ids(db: Session, tenant_id: str, group_id: uuid.UUID | None, endpoint_id: uuid.UUID | None) -> None:
    if group_id is not None:
        group_for_tenant(db, group_id, tenant_id)
    if endpoint_id is not None:
        endpoint = db.get(Endpoint, endpoint_id)
        if endpoint is None or endpoint.tenant_id != tenant_id:
            raise NotFoundError("Endpoint was not found.")
