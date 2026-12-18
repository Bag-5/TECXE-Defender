"""Phase 70: streaming alert export to Splunk, Elastic, Sentinel, syslog/CEF and webhooks.

Each tenant configures one or more :class:`SiemTarget` rows. A recurring job (or
manual trigger) exports alerts newer than the target's cursor, formatted for the
target kind, and records a :class:`SiemExportRun`. Failures are recorded and the
cursor is not advanced past unsent alerts.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import socket
import uuid
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from tecxe_api.core.config import Settings
from tecxe_api.core.errors import BadRequestError, NotFoundError
from tecxe_api.db.base import as_utc, utcnow
from tecxe_api.models import Alert, Endpoint, SiemExportCursor, SiemExportRun, SiemTarget
from tecxe_api.services import jobs
from tecxe_api.services.audit import record_audit

SIEM_KINDS = ("syslog_cef", "splunk_hec", "elastic_http", "sentinel_http", "webhook")
SEVERITY_ORDER = {"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
CEF_SEVERITY = {"informational": 1, "low": 3, "medium": 5, "high": 7, "critical": 10}
BATCH_SIZE = 200
MAX_BATCHES_PER_RUN = 10


def validate_target(kind: str, config: dict[str, Any], min_severity: str) -> dict[str, Any]:
    if kind not in SIEM_KINDS:
        raise BadRequestError("Unsupported SIEM target kind.", details={"allowed": list(SIEM_KINDS)})
    if min_severity not in SEVERITY_ORDER:
        raise BadRequestError("Unsupported min_severity.", details={"allowed": list(SEVERITY_ORDER)})
    if not isinstance(config, dict):
        raise BadRequestError("Target config must be an object.")
    clean: dict[str, Any] = {}
    if kind == "syslog_cef":
        host = str(config.get("host") or "").strip()
        if not host or len(host) > 255:
            raise BadRequestError("syslog_cef requires 'host'.")
        try:
            port = int(config.get("port") or 514)
        except (TypeError, ValueError):
            raise BadRequestError("syslog_cef 'port' must be an integer.") from None
        if not (1 <= port <= 65535):
            raise BadRequestError("syslog_cef 'port' out of range.")
        protocol = str(config.get("protocol") or "udp").lower()
        if protocol not in ("udp", "tcp"):
            raise BadRequestError("syslog_cef 'protocol' must be udp or tcp.")
        clean = {"host": host, "port": port, "protocol": protocol, "facility": int(config.get("facility") or 13)}
    elif kind == "splunk_hec":
        url = _url(config.get("url"), "https://splunk.example.com:8088/services/collector/event")
        token = str(config.get("token") or "").strip()
        if not token or len(token) > 300:
            raise BadRequestError("splunk_hec requires 'token'.")
        clean = {"url": url, "token": token, "sourcetype": str(config.get("sourcetype") or "tecxe:alert")[:100], "index": str(config.get("index") or "main")[:100], "verify_tls": bool(config.get("verify_tls", True))}
    elif kind == "elastic_http":
        url = _url(config.get("url"), "https://elastic.example.com:9200")
        if not str(config.get("index") or "").strip():
            raise BadRequestError("elastic_http requires 'index'.")
        clean = {"url": url, "index": str(config["index"])[:100], "api_key": str(config.get("api_key") or "")[:500], "username": str(config.get("username") or "")[:200], "password": str(config.get("password") or "")[:500], "verify_tls": bool(config.get("verify_tls", True))}
    elif kind == "sentinel_http":
        workspace_id = str(config.get("workspace_id") or "").strip()
        shared_key = str(config.get("shared_key") or "").strip()
        if not workspace_id or not shared_key:
            raise BadRequestError("sentinel_http requires 'workspace_id' and 'shared_key'.")
        clean = {"workspace_id": workspace_id[:100], "shared_key": shared_key[:300], "log_type": str(config.get("log_type") or "TECXEAlert")[:50]}
    else:  # webhook
        url = _url(config.get("url"), "https://hooks.example.com/tecxe")
        clean = {"url": url, "secret": str(config.get("secret") or "")[:300]}
    return clean


def _url(value: Any, example: str) -> str:
    raw = str(value or "").strip()
    parsed = urlparse(raw)
    if parsed.scheme not in ("http", "https") or not parsed.netloc or len(raw) > 500:
        raise BadRequestError(f"Target url must be an http(s) URL, e.g. {example}.")
    return raw.rstrip("/")


def alert_document(alert: Alert, endpoint: Endpoint | None, tenant_id: str) -> dict[str, Any]:
    return {
        "id": str(alert.id),
        "tenant_id": tenant_id,
        "title": alert.title,
        "description": alert.description,
        "rule_id": alert.rule_id,
        "category": alert.category,
        "severity": alert.severity,
        "confidence": alert.confidence,
        "status": alert.status,
        "techniques": list(alert.techniques or []),
        "event_ids": list(alert.event_ids or []),
        "evidence": alert.evidence or {},
        "endpoint": None
        if endpoint is None
        else {
            "id": str(endpoint.id),
            "hostname": endpoint.hostname,
            "os_name": endpoint.os_name,
            "os_version": endpoint.os_version,
            "tags": list(endpoint.tags or []),
        },
        "created_at": as_utc(alert.created_at).isoformat(),
    }


def _cef_escape(value: Any) -> str:
    text = str(value if value is not None else "")
    return text.replace("\\", "\\\\").replace("|", "\\|").replace("=", "\\=").replace("\n", " ")


def format_cef(alert: Alert, endpoint: Endpoint | None, tenant_id: str) -> str:
    header = "|".join(
        [
            "CEF:0",
            "TECXE",
            "Defender",
            "1.0",
            _cef_escape(alert.rule_id[:100]),
            _cef_escape(alert.title[:200]),
            str(CEF_SEVERITY.get(alert.severity, 5)),
        ]
    )
    ext = {
        "rt": int(as_utc(alert.created_at).timestamp() * 1000),
        "cs1": alert.category,
        "cs1Label": "Category",
        "cs2": alert.severity,
        "cs2Label": "Severity",
        "cn1": alert.confidence,
        "cn1Label": "Confidence",
        "cs3": alert.status,
        "cs3Label": "Status",
        "act": alert.rule_id,
        "dvchost": endpoint.hostname if endpoint else "",
        "deviceExternalId": str(alert.id),
        "duser": tenant_id,
        "msg": (alert.description or alert.title)[:1500],
    }
    parts = [f"{key}={_cef_escape(value)}" for key, value in ext.items() if value not in ("", None)]
    return f"{header}|{' '.join(parts)}"


def _send_syslog(alert: Alert, endpoint: Endpoint | None, tenant_id: str, target: SiemTarget) -> None:
    cfg = target.config or {}
    cef = format_cef(alert, endpoint, tenant_id).replace("\r", " ").replace("\n", " ")
    facility = int(cfg.get("facility") or 13)
    pri = facility * 8 + 6
    stamp = as_utc(alert.created_at).strftime("%Y-%m-%dT%H:%M:%SZ")
    payload = f"<{pri}>1 {stamp} {socket.gethostname()} TECXE-Defender - CEFFMT - {cef}".encode("utf-8")
    if cfg.get("protocol") == "tcp":
        with socket.create_connection((cfg["host"], int(cfg["port"])), timeout=5) as sock:
            sock.sendall(payload + b"\n")
    else:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(5)
            sock.sendto(payload, (cfg["host"], int(cfg["port"])))


def _post(client: httpx.Client, url: str, content: bytes, headers: dict[str, str]) -> None:
    response = client.post(url, content=content, headers=headers)
    if response.status_code >= 300:
        raise RuntimeError(f"HTTP {response.status_code}: {response.text[:200]}")


def _send_splunk(client: httpx.Client, docs: list[dict[str, Any]], target: SiemTarget) -> None:
    cfg = target.config or {}
    lines = [
        json.dumps({"time": int(datetime.fromisoformat(doc["created_at"]).timestamp()), "host": "tecxe-defender", "source": "tecxe:alerts", "sourcetype": cfg.get("sourcetype") or "tecxe:alert", "index": cfg.get("index") or "main", "event": doc}, separators=(",", ":"))
        for doc in docs
    ]
    _post(
        client, cfg["url"], "\n".join(lines).encode("utf-8"),
        {"Authorization": f"Splunk {cfg['token']}", "Content-Type": "application/json"},
    )


def _send_elastic(client: httpx.Client, docs: list[dict[str, Any]], target: SiemTarget, settings: Settings) -> None:
    cfg = target.config or {}
    index = cfg["index"]
    body = "".join(
        json.dumps({"index": {"_index": index, "_id": doc["id"]}}) + "\n" + json.dumps(doc) + "\n"
        for doc in docs
    ).encode("utf-8")
    headers = {"Content-Type": "application/x-ndjson"}
    if cfg.get("api_key"):
        headers["Authorization"] = f"ApiKey {cfg['api_key']}"
    elif cfg.get("username"):
        basic = base64.b64encode(f"{cfg['username']}:{cfg.get('password') or ''}".encode()).decode()
        headers["Authorization"] = f"Basic {basic}"
    _post(client, f"{cfg['url']}/_bulk", body, headers)


def _sentinel_signature(workspace_id: str, shared_key: str, date: str, content_length: int, method: str, content_type: str, resource: str) -> str:
    string_to_hash = f"{method}\n{content_length}\n{content_type}\nx-ms-date:{date}\n{resource}"
    decoded = base64.b64decode(shared_key)
    digest = hmac.new(decoded, string_to_hash.encode("utf-8"), hashlib.sha256).digest()
    return base64.b64encode(digest).decode()


def _send_sentinel(client: httpx.Client, docs: list[dict[str, Any]], target: SiemTarget) -> None:
    cfg = target.config or {}
    body = json.dumps([{**doc, "TimeGenerated": doc["created_at"]} for doc in docs], separators=(",", ":")).encode("utf-8")
    date = datetime.now(timezone.utc).strftime("%a, %d %b %Y %H:%M:%S GMT")
    resource = "/api/logs"
    content_type = "application/json"
    signature = _sentinel_signature(cfg["workspace_id"], cfg["shared_key"], date, len(body), "POST", content_type, resource)
    url = f"https://{cfg['workspace_id']}.ods.opinsights.azure.com{resource}?api-version=2016-04-01"
    _post(
        client, url, body,
        {"Content-Type": content_type, "Log-Type": cfg.get("log_type") or "TECXEAlert", "Authorization": f"SharedKey {cfg['workspace_id']}:{signature}", "x-ms-date": date},
    )


def _send_webhook(client: httpx.Client, docs: list[dict[str, Any]], target: SiemTarget) -> None:
    cfg = target.config or {}
    raw = json.dumps({"source": "tecxe-defender", "alerts": docs}, separators=(",", ":"), sort_keys=True)
    headers = {"Content-Type": "application/json", "User-Agent": "TECXE-Defender/1.0"}
    if cfg.get("secret"):
        signature = hmac.new(str(cfg["secret"]).encode("utf-8"), raw.encode("utf-8"), hashlib.sha256).hexdigest()
        headers["X-TECXE-Signature"] = f"sha256={signature}"
    _post(client, cfg["url"], raw.encode("utf-8"), headers)


def _cursor_tuple(last_at: datetime | None, last_id: uuid.UUID | None) -> tuple[float, str]:
    if last_at is None:
        return (0.0, "")
    return (as_utc(last_at).timestamp(), str(last_id or ""))


def export_target(db: Session, settings: Settings, target: SiemTarget, *, actor: Any = None, ip_address: str | None = None) -> dict[str, Any]:
    cursor = db.get(SiemExportCursor, target.id)
    if cursor is None:
        cursor = SiemExportCursor(target_id=target.id, updated_at=utcnow())
        db.add(cursor)
    run = SiemExportRun(target_id=target.id, tenant_id=target.tenant_id, status="running", count=0, started_at=utcnow())
    db.add(run)
    db.flush()
    min_rank = SEVERITY_ORDER.get(target.min_severity, 0)
    last_at, last_id = _cursor_tuple(cursor.last_created_at, cursor.last_alert_id)
    sent = 0
    error: str | None = None
    verify = bool((target.config or {}).get("verify_tls", True)) if target.kind in ("splunk_hec", "elastic_http") else True
    try:
        with httpx.Client(timeout=settings.siem_timeout_seconds, follow_redirects=False, verify=verify) as client:
            for _ in range(MAX_BATCHES_PER_RUN):
                rows = db.scalars(
                    select(Alert)
                    .where(
                        Alert.tenant_id == target.tenant_id,
                        Alert.created_at >= (cursor.last_created_at or datetime.min.replace(tzinfo=timezone.utc)),
                    )
                    .order_by(Alert.created_at.asc(), Alert.id.asc())
                    .limit(BATCH_SIZE)
                ).all()
                batch: list[Alert] = []
                for alert in rows:
                    if SEVERITY_ORDER.get(alert.severity, 0) < min_rank:
                        continue
                    if _cursor_tuple(alert.created_at, alert.id) <= (last_at, last_id):
                        continue
                    batch.append(alert)
                    if len(batch) >= BATCH_SIZE:
                        break
                if not batch:
                    break
                endpoints: dict[uuid.UUID, Endpoint] = {}
                for alert in batch:
                    if alert.endpoint_id not in endpoints:
                        ep = db.get(Endpoint, alert.endpoint_id)
                        if ep is not None:
                            endpoints[alert.endpoint_id] = ep
                docs = [alert_document(alert, endpoints.get(alert.endpoint_id), target.tenant_id) for alert in batch]
                if target.kind == "syslog_cef":
                    for alert in batch:
                        _send_syslog(alert, endpoints.get(alert.endpoint_id), target.tenant_id, target)
                elif target.kind == "splunk_hec":
                    _send_splunk(client, docs, target)
                elif target.kind == "elastic_http":
                    _send_elastic(client, docs, target, settings)
                elif target.kind == "sentinel_http":
                    _send_sentinel(client, docs, target)
                else:
                    _send_webhook(client, docs, target)
                sent += len(batch)
                last_alert = batch[-1]
                cursor.last_created_at = as_utc(last_alert.created_at)
                cursor.last_alert_id = last_alert.id
                cursor.updated_at = utcnow()
                if len(batch) < BATCH_SIZE:
                    break
    except Exception as exc:  # noqa: BLE001 - recorded on the export run
        error = f"{type(exc).__name__}: {str(exc)[:400]}"
    run.count = sent
    run.status = "succeeded" if error is None else "failed"
    run.error = error
    run.finished_at = utcnow()
    record_audit(
        db, actor_type="user" if actor else "system", actor_id=str(getattr(actor, "id", "siem_export")),
        action="siem.export_run", target_type="siem_target", target_id=str(target.id), ip_address=ip_address,
        details={"kind": target.kind, "count": sent, "status": run.status, "error": error},
        user_id=getattr(actor, "id", None), tenant_id=target.tenant_id,
    )
    db.commit()
    return {"run_id": str(run.id), "target_id": str(target.id), "status": run.status, "count": sent, "error": error}


def export_all_targets(db: Session, settings: Settings, tenant_id: str | None = None) -> dict[str, Any]:
    statement = select(SiemTarget).where(SiemTarget.enabled.is_(True))
    if tenant_id:
        statement = statement.where(SiemTarget.tenant_id == tenant_id)
    targets = db.scalars(statement.limit(200)).all()
    results = []
    for target in targets:
        results.append(export_target(db, settings, target))
    return {"targets": len(targets), "exported": sum(r["count"] for r in results), "failed": sum(1 for r in results if r["status"] == "failed"), "runs": results}


def target_for_tenant(db: Session, target_id: uuid.UUID, tenant_id: str) -> SiemTarget:
    target = db.get(SiemTarget, target_id)
    if target is None or target.tenant_id != tenant_id:
        raise NotFoundError("SIEM target was not found.")
    return target


@jobs.register("siem.export_targets")
def _job_export_targets(db: Session, payload: dict) -> None:
    from tecxe_api.core.config import get_settings

    export_all_targets(db, get_settings(), payload.get("tenant_id"))


@jobs.register("ticketing.sync_all")
def _job_sync_tickets(db: Session, payload: dict) -> None:
    from tecxe_api.core.config import get_settings
    from tecxe_api.services import ticketing

    ticketing.sync_all_links(db, get_settings(), payload.get("tenant_id"))
