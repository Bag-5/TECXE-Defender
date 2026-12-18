"""Phase 69: two-way ticketing integration with Jira and ServiceNow.

Incidents link to one external ticket per provider. Creating a link creates the
remote issue/ticket; syncing pulls remote status and comments, pushes local
incident status changes and analyst notes that have not been pushed yet.
Connection settings are stored per tenant in ``ticketing_configs``; secrets are
never returned by the API.
"""

from __future__ import annotations

import base64
import uuid
from typing import Any
from urllib.parse import quote, urlparse

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from tecxe_api.core.config import Settings
from tecxe_api.core.errors import BadRequestError, ConflictError, NotFoundError, ServiceUnavailableError
from tecxe_api.db.base import as_utc, utcnow
from tecxe_api.models import Incident, InvestigationNote, TicketLink, TicketingConfig
from tecxe_api.services.audit import record_audit

PROVIDERS = ("jira", "servicenow")
INCIDENT_TO_JIRA_STATUS = {"open": "To Do", "investigating": "In Progress", "contained": "In Progress", "resolved": "Done", "closed": "Done"}
INCIDENT_TO_SNOW_STATE = {"open": "1", "investigating": "2", "contained": "2", "resolved": "6", "closed": "7"}


def validate_config(provider: str, base_url: str, config: dict[str, Any]) -> dict[str, Any]:
    if provider not in PROVIDERS:
        raise BadRequestError("Unsupported ticketing provider.", details={"allowed": list(PROVIDERS)})
    parsed = urlparse(base_url.strip())
    if parsed.scheme not in ("http", "https") or not parsed.netloc or len(base_url) > 500:
        raise BadRequestError("Ticketing base_url must be an http(s) URL.")
    if not isinstance(config, dict):
        raise BadRequestError("Ticketing config must be an object.")
    if provider == "jira":
        for key in ("email", "api_token", "project_key"):
            if not str(config.get(key) or "").strip():
                raise BadRequestError(f"Jira config requires '{key}'.")
        clean = {
            "email": str(config["email"])[:300],
            "api_token": str(config["api_token"])[:1000],
            "project_key": str(config["project_key"])[:32],
            "issue_type": str(config.get("issue_type") or "Task")[:64],
        }
    else:
        for key in ("username", "password"):
            if not str(config.get(key) or "").strip():
                raise BadRequestError(f"ServiceNow config requires '{key}'.")
        clean = {
            "username": str(config["username"])[:300],
            "password": str(config["password"])[:1000],
            "table": str(config.get("table") or "incident")[:64],
            "assignment_group": str(config.get("assignment_group") or "")[:200],
        }
    return clean


def upsert_config(
    db: Session, *, tenant_id: str, actor: Any, provider: str, base_url: str,
    config: dict[str, Any], ip_address: str | None,
) -> TicketingConfig:
    clean = validate_config(provider, base_url, config)
    row = db.scalar(
        select(TicketingConfig).where(TicketingConfig.tenant_id == tenant_id, TicketingConfig.provider == provider)
    )
    if row is None:
        row = TicketingConfig(tenant_id=tenant_id, provider=provider, base_url=base_url.strip(), config=clean, enabled=True)
        db.add(row)
    else:
        row.base_url = base_url.strip()
        row.config = clean
        row.enabled = True
    record_audit(
        db, actor_type="user", actor_id=str(getattr(actor, "id", "system")), action="ticketing.config_updated",
        target_type="ticketing_config", target_id=provider, ip_address=ip_address,
        details={"provider": provider, "base_url": base_url.strip()}, user_id=getattr(actor, "id", None), tenant_id=tenant_id,
    )
    db.commit()
    db.refresh(row)
    return row


def redact_config(row: TicketingConfig) -> dict[str, Any]:
    cfg = dict(row.config or {})
    for secret_key in ("api_token", "password"):
        if secret_key in cfg:
            cfg[secret_key] = "***"
    return {"id": str(row.id), "provider": row.provider, "base_url": row.base_url, "config": cfg, "enabled": row.enabled}


def _jira_client(row: TicketingConfig) -> tuple[str, dict[str, str]]:
    auth = base64.b64encode(f"{row.config['email']}:{row.config['api_token']}".encode()).decode()
    return row.base_url.rstrip("/"), {"Authorization": f"Basic {auth}", "Content-Type": "application/json", "Accept": "application/json"}


def _snow_client(row: TicketingConfig) -> tuple[str, dict[str, str]]:
    auth = base64.b64encode(f"{row.config['username']}:{row.config['password']}".encode()).decode()
    return row.base_url.rstrip("/"), {"Authorization": f"Basic {auth}", "Content-Type": "application/json", "Accept": "application/json"}


def _request(timeout: float, method: str, url: str, headers: dict[str, str], body: dict[str, Any] | None = None) -> dict[str, Any]:
    try:
        with httpx.Client(timeout=timeout, follow_redirects=False) as client:
            response = client.request(method, url, headers=headers, json=body)
    except httpx.HTTPError as exc:
        raise ServiceUnavailableError(f"Ticketing provider request failed: {type(exc).__name__}") from None
    if response.status_code >= 300:
        raise ServiceUnavailableError(
            "Ticketing provider rejected the request.",
            details={"status": response.status_code, "body": response.text[:300]},
        )
    if not response.content:
        return {}
    try:
        data = response.json()
    except ValueError:
        return {"raw": response.text[:1000]}
    return data if isinstance(data, dict) else {"data": data}


def _incident_text(incident: Incident) -> tuple[str, str]:
    title = f"[TECXE {incident.severity.upper()}] {incident.title}"[:250]
    lines = [
        f"Incident: {incident.id}",
        f"Severity: {incident.severity}",
        f"Status: {incident.status}",
        "",
        incident.summary or "(no summary)",
        "",
        "Managed by TECXE-Defender. Replies and status changes sync back to the incident.",
    ]
    return title, "\n".join(lines)


def _create_remote(row: TicketingConfig, incident: Incident, settings: Settings) -> dict[str, Any]:
    title, description = _incident_text(incident)
    if row.provider == "jira":
        base, headers = _jira_client(row)
        body = {
            "fields": {
                "project": {"key": row.config["project_key"]},
                "summary": title,
                "description": description,
                "issuetype": {"name": row.config.get("issue_type") or "Task"},
            }
        }
        data = _request(settings.ticketing_timeout_seconds, "POST", f"{base}/rest/api/3/issue", headers, body)
        key = str(data.get("key") or "")
        return {
            "external_id": str(data.get("id") or key),
            "external_key": key,
            "external_url": f"{base}/browse/{quote(key)}" if key else base,
            "raw_status": "To Do",
            "response": {k: data.get(k) for k in ("id", "key", "self")},
        }
    base, headers = _snow_client(row)
    body = {
        "short_description": title,
        "description": description,
        "urgency": {"critical": "1", "high": "1", "medium": "2", "low": "3"}.get(incident.severity, "2"),
        "state": INCIDENT_TO_SNOW_STATE.get(incident.status, "1"),
    }
    if row.config.get("assignment_group"):
        body["assignment_group"] = row.config["assignment_group"]
    data = _request(settings.ticketing_timeout_seconds, "POST", f"{base}/api/now/table/{row.config.get('table') or 'incident'}", headers, body)
    result = data.get("result") if isinstance(data.get("result"), dict) else {}
    sys_id = str(result.get("sys_id") or "")
    number = str(result.get("number") or sys_id)
    return {
        "external_id": sys_id or number,
        "external_key": number,
        "external_url": f"{base}/nav_to.do?uri=incident.do?sys_id={sys_id}" if sys_id else base,
        "raw_status": str(result.get("state") or "1"),
        "response": {"sys_id": sys_id, "number": number},
    }


def create_link(
    db: Session, settings: Settings, *, actor: Any, incident: Incident, provider: str,
    ip_address: str | None,
) -> TicketLink:
    if provider not in PROVIDERS:
        raise BadRequestError("Unsupported ticketing provider.", details={"allowed": list(PROVIDERS)})
    config = db.scalar(
        select(TicketingConfig).where(
            TicketingConfig.tenant_id == incident.tenant_id, TicketingConfig.provider == provider,
            TicketingConfig.enabled.is_(True),
        )
    )
    if config is None:
        raise BadRequestError("Ticketing provider is not configured for this tenant.", details={"provider": provider})
    existing = db.scalar(
        select(TicketLink).where(TicketLink.incident_id == incident.id, TicketLink.provider == provider)
    )
    if existing is not None:
        raise ConflictError("Incident is already linked to a ticket for this provider.", details={"ticket_id": str(existing.id)})
    remote = _create_remote(config, incident, settings)
    now = utcnow()
    link = TicketLink(
        tenant_id=incident.tenant_id, incident_id=incident.id, provider=provider,
        external_id=remote["external_id"][:200], external_key=remote["external_key"][:100],
        external_url=remote["external_url"][:600], external_status=remote.get("raw_status") or "",
        sync_state={"pushed_status": incident.status, "pushed_notes": [], "comments_seen": 0},
        created_by_id=getattr(actor, "id", None), created_at=now, last_synced_at=now,
    )
    db.add(link)
    record_audit(
        db, actor_type="user", actor_id=str(getattr(actor, "id", "system")), action="ticketing.ticket_created",
        target_type="ticket_link", target_id=str(link.id), ip_address=ip_address,
        details={"provider": provider, "incident_id": str(incident.id), "external_key": link.external_key},
        user_id=getattr(actor, "id", None), tenant_id=incident.tenant_id,
    )
    db.commit()
    db.refresh(link)
    return link


def _remote_add_comment(row: TicketingConfig, link: TicketLink, body: str, settings: Settings) -> None:
    if row.provider == "jira":
        base, headers = _jira_client(row)
        _request(
            settings.ticketing_timeout_seconds, "POST", f"{base}/rest/api/3/issue/{quote(link.external_key or link.external_id)}/comment",
            headers, {"body": {"type": "doc", "version": 1, "content": [{"type": "paragraph", "content": [{"type": "text", "text": body}]}]}},
        )
    else:
        base, headers = _snow_client(row)
        _request(
            settings.ticketing_timeout_seconds, "POST",
            f"{base}/api/now/table/{row.config.get('table') or 'incident'}/{quote(link.external_id)}",
            headers, {"comments": body},
        )


def _remote_update_status(row: TicketingConfig, link: TicketLink, incident_status: str, settings: Settings) -> str:
    if row.provider == "jira":
        base, headers = _jira_client(row)
        target = INCIDENT_TO_JIRA_STATUS.get(incident_status, "In Progress")
        data = _request(
            settings.ticketing_timeout_seconds, "GET",
            f"{base}/rest/api/3/issue/{quote(link.external_key or link.external_id)}?fields=status",
            headers,
        )
        fields = data.get("fields") if isinstance(data.get("fields"), dict) else {}
        current = (fields.get("status") or {}).get("name") if isinstance(fields.get("status"), dict) else None
        if current != target:
            _request(
                settings.ticketing_timeout_seconds, "POST",
                f"{base}/rest/api/3/issue/{quote(link.external_key or link.external_id)}/transitions",
                headers, {"transition": {"name": "Done" if target == "Done" else "In Progress"}},
            )
        return target
    base, headers = _snow_client(row)
    state = INCIDENT_TO_SNOW_STATE.get(incident_status, "2")
    _request(
        settings.ticketing_timeout_seconds, "PATCH",
        f"{base}/api/now/table/{row.config.get('table') or 'incident'}/{quote(link.external_id)}",
        headers, {"state": state},
    )
    return state


def _remote_comments(row: TicketingConfig, link: TicketLink, settings: Settings) -> list[dict[str, str]]:
    if row.provider == "jira":
        base, headers = _jira_client(row)
        data = _request(
            settings.ticketing_timeout_seconds, "GET",
            f"{base}/rest/api/3/issue/{quote(link.external_key or link.external_id)}/comment?maxResults=50&orderBy=created",
            headers,
        )
        out = []
        for item in (data.get("comments") if isinstance(data.get("comments"), list) else []):
            author = (item.get("author") or {}).get("displayName") if isinstance(item.get("author"), dict) else "jira"
            body = item.get("body")
            if isinstance(body, dict):
                texts: list[str] = []

                def walk(node: Any) -> None:
                    if isinstance(node, dict):
                        if node.get("type") == "text" and isinstance(node.get("text"), str):
                            texts.append(node["text"])
                        for child in node.get("content") or []:
                            walk(child)
                    elif isinstance(node, list):
                        for child in node:
                            walk(child)

                walk(body)
                body = " ".join(texts)
            out.append({"author": str(author or "jira")[:120], "body": str(body or "")[:2000], "created": str(item.get("created") or "")})
        return out
    base, headers = _snow_client(row)
    data = _request(
        settings.ticketing_timeout_seconds, "GET",
        f"{base}/api/now/table/{row.config.get('table') or 'incident'}/{quote(link.external_id)}?sysparm_fields=comments,state,sys_updated_on",
        headers,
    )
    result = data.get("result") if isinstance(data.get("result"), dict) else {}
    comments_raw = str(result.get("comments") or "")
    return [{"author": "servicenow", "body": c.strip()[:2000], "created": str(result.get("sys_updated_on") or "")} for c in comments_raw.splitlines() if c.strip()][-20:]


def _remote_status(row: TicketingConfig, link: TicketLink, settings: Settings) -> tuple[str, str | None]:
    if row.provider == "jira":
        base, headers = _jira_client(row)
        data = _request(
            settings.ticketing_timeout_seconds, "GET",
            f"{base}/rest/api/3/issue/{quote(link.external_key or link.external_id)}?fields=status,updated",
            headers,
        )
        fields = data.get("fields") if isinstance(data.get("fields"), dict) else {}
        status_name = (fields.get("status") or {}).get("name") if isinstance(fields.get("status"), dict) else ""
        return str(status_name or ""), str(fields.get("updated") or "") or None
    base, headers = _snow_client(row)
    data = _request(
        settings.ticketing_timeout_seconds, "GET",
        f"{base}/api/now/table/{row.config.get('table') or 'incident'}/{quote(link.external_id)}?sysparm_fields=state,sys_updated_on",
        headers,
    )
    result = data.get("result") if isinstance(data.get("result"), dict) else {}
    return str(result.get("state") or ""), str(result.get("sys_updated_on") or "") or None


def _status_from_remote(provider: str, remote_status: str) -> str | None:
    lowered = remote_status.strip().lower()
    if provider == "jira":
        if lowered in ("done", "closed", "resolved"):
            return "resolved"
        if lowered in ("in progress", "in review"):
            return "investigating"
        if lowered in ("to do", "open", "reopened"):
            return "open"
        return None
    mapping = {"7": "resolved", "6": "resolved", "2": "investigating", "3": "investigating", "1": "open"}
    return mapping.get(lowered)


def sync_link(
    db: Session, settings: Settings, *, link: TicketLink, incident: Incident, actor: Any,
    ip_address: str | None, push: bool = True,
) -> dict[str, Any]:
    row = db.scalar(
        select(TicketingConfig).where(
            TicketingConfig.tenant_id == link.tenant_id, TicketingConfig.provider == link.provider,
            TicketingConfig.enabled.is_(True),
        )
    )
    if row is None:
        raise BadRequestError("Ticketing provider is not configured for this tenant.", details={"provider": link.provider})
    state = dict(link.sync_state or {})
    pushed_notes: list[str] = list(state.get("pushed_notes") or [])
    notes = db.scalars(
        select(InvestigationNote).where(InvestigationNote.incident_id == incident.id).order_by(InvestigationNote.created_at.asc())
    ).all()
    pushed = 0
    if push:
        if state.get("pushed_status") != incident.status:
            state["remote_status"] = _remote_update_status(row, link, incident.status, settings)
            state["pushed_status"] = incident.status
            pushed += 1
        for note in notes:
            note_key = str(note.id)
            if note_key in pushed_notes:
                continue
            _remote_add_comment(row, link, f"[TECXE note by {note.author_email}] {note.content}", settings)
            pushed_notes.append(note_key)
            pushed += 1
    remote_status, updated = _remote_status(row, link, settings)
    comments = _remote_comments(row, link, settings)
    seen = int(state.get("comments_seen") or 0)
    new_comments = comments[seen:] if seen <= len(comments) else comments
    imported = 0
    existing_bodies = {note.content for note in notes}
    for comment in new_comments:
        marker = f"[{link.provider} comment by {comment['author']}] {comment['body']}".strip()
        if marker[:2000] in existing_bodies:
            continue
        db.add(
            InvestigationNote(
                incident_id=incident.id, author_id=None, author_email=f"{comment['author']}@{link.provider}",
                content=marker[:6000],
            )
        )
        imported += 1
    state["comments_seen"] = len(comments)
    mapped = _status_from_remote(link.provider, remote_status)
    status_changed_to = None
    if mapped and mapped != incident.status and mapped in ("open", "investigating", "resolved"):
        incident.status = mapped
        status_changed_to = mapped
        if mapped == "resolved":
            incident.closed_at = utcnow()
    link.external_status = remote_status[:100]
    link.external_updated_at = updated
    link.sync_state = {**state, "pushed_notes": pushed_notes}
    link.last_synced_at = utcnow()
    record_audit(
        db, actor_type="user", actor_id=str(getattr(actor, "id", "system")), action="ticketing.ticket_synced",
        target_type="ticket_link", target_id=str(link.id), ip_address=ip_address,
        details={"provider": link.provider, "pushed": pushed, "imported_comments": imported, "status": link.external_status},
        user_id=getattr(actor, "id", None), tenant_id=link.tenant_id,
    )
    db.commit()
    return {
        "ticket_id": str(link.id),
        "pushed": pushed,
        "imported_comments": imported,
        "external_status": link.external_status,
        "incident_status": incident.status,
        "incident_status_changed_to": status_changed_to,
    }


def link_for_tenant(db: Session, link_id: uuid.UUID, tenant_id: str) -> TicketLink:
    link = db.get(TicketLink, link_id)
    if link is None or link.tenant_id != tenant_id:
        raise NotFoundError("Ticket link was not found.")
    return link


def sync_all_links(db: Session, settings: Settings, tenant_id: str | None = None) -> dict[str, Any]:
    statement = select(TicketLink)
    if tenant_id:
        statement = statement.where(TicketLink.tenant_id == tenant_id)
    links = db.scalars(statement.limit(500)).all()
    synced = 0
    errors = 0
    for link in links:
        incident = db.get(Incident, link.incident_id)
        if incident is None:
            continue
        try:
            sync_link(db, settings, link=link, incident=incident, actor=None, ip_address=None)
            synced += 1
        except Exception:  # noqa: BLE001 - one tenant's failing provider never blocks the rest
            errors += 1
            db.rollback()
    return {"synced": synced, "errors": errors}
