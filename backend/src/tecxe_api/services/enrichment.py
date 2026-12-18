"""Phase 56: observable enrichment with a database cache.

Built-in (offline, always on):
- IP classification: private / loopback / reserved / multicast / global
- local threat intel: matching IOCs and their sources
- local sightings: how many hosts and events saw the value (last 30 days)

Optional providers (off unless configured; called only when an analyst asks):
- GeoIP/ASN from a local MaxMind .mmdb file (`GEOIP_DB_PATH`, needs `maxminddb`)
- VirusTotal file/IP/domain reputation (`VIRUSTOTAL_API_KEY`), rate-limited

Results are cached in `enrichment_cache` (default 24 h) so repeat lookups cost
nothing and external quotas are respected.
"""

from __future__ import annotations

import ipaddress
import threading
import time
from datetime import timedelta
from typing import Any

import httpx
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from tecxe_api.core.config import Settings
from tecxe_api.db.base import as_utc, utcnow
from tecxe_api.models import EnrichmentCache, Event, Ioc
from tecxe_api.services.annotate import classify, normalize_ioc

CACHE_TTL = timedelta(hours=24)
_VT_MIN_INTERVAL = 15.0  # public VirusTotal API: 4 requests/minute
_vt_lock = threading.Lock()
_vt_last = 0.0


def _ip_info(value: str) -> dict[str, Any]:
    ip = ipaddress.ip_address(value)
    scope = (
        "loopback" if ip.is_loopback else "private" if ip.is_private else "link_local" if ip.is_link_local
        else "multicast" if ip.is_multicast else "reserved" if ip.is_reserved else "global"
    )
    return {"version": ip.version, "scope": scope}


def _geoip(settings: Settings, value: str) -> dict[str, Any] | None:
    if not settings.geoip_db_path:
        return None
    try:
        import maxminddb  # type: ignore[import-not-found]
    except ImportError:
        return {"error": "maxminddb not installed"}
    try:
        with maxminddb.open_database(settings.geoip_db_path) as reader:
            rec = reader.get(value) or {}
    except (OSError, ValueError) as exc:
        return {"error": type(exc).__name__}
    return {
        "country": ((rec.get("country") or {}).get("iso_code")),
        "city": (((rec.get("city") or {}).get("names") or {}).get("en")),
        "asn": rec.get("autonomous_system_number"),
        "as_org": rec.get("autonomous_system_organization"),
    }


def _virustotal(settings: Settings, kind: str, value: str, client: httpx.Client | None = None) -> dict[str, Any] | None:
    key = settings.virustotal_api_key.get_secret_value() if settings.virustotal_api_key else ""
    if not key:
        return None
    path = {"md5": "files", "sha1": "files", "sha256": "files", "ipv4": "ip_addresses", "ipv6": "ip_addresses", "domain": "domains"}.get(kind)
    if path is None:
        return None
    global _vt_last
    with _vt_lock:
        wait = _VT_MIN_INTERVAL - (time.monotonic() - _vt_last)
        if wait > 0:
            return {"error": "rate_limited", "retry_after_seconds": round(wait, 1)}
        _vt_last = time.monotonic()
    own = client is None
    client = client or httpx.Client(timeout=20)
    try:
        resp = client.get(f"https://www.virustotal.com/api/v3/{path}/{value}", headers={"x-apikey": key})
        if resp.status_code == 404:
            return {"found": False}
        resp.raise_for_status()
        attrs = (resp.json().get("data") or {}).get("attributes") or {}
    except (httpx.HTTPError, ValueError) as exc:
        return {"error": type(exc).__name__}
    finally:
        if own:
            client.close()
    stats = attrs.get("last_analysis_stats") or {}
    return {
        "found": True,
        "malicious": stats.get("malicious", 0),
        "suspicious": stats.get("suspicious", 0),
        "harmless": stats.get("harmless", 0),
        "reputation": attrs.get("reputation"),
        "signed": (attrs.get("signature_info") or {}).get("verified"),
        "names": (attrs.get("names") or [])[:5],
    }


def _sightings(db: Session, kind: str, value: str) -> dict[str, Any]:
    field = {"sha256": "sha256", "md5": "md5", "sha1": "sha1", "ipv4": "remote_ip", "ipv6": "remote_ip", "domain": "domain"}.get(kind)
    if field is None:
        return {}
    since = utcnow() - timedelta(days=30)
    rows = db.execute(
        select(Event.endpoint_id, func.count())
        .where(Event.received_at >= since, Event.payload[field].as_string() == value)
        .group_by(Event.endpoint_id)
        .limit(500)
    ).all()
    return {"hosts": len(rows), "events": int(sum(c for _, c in rows)), "window_days": 30}


def enrich(db: Session, settings: Settings, kind: str | None, value: str, *, external: bool = False) -> dict[str, Any]:
    kind = kind or classify(value)
    if kind is None:
        raise ValueError("cannot determine observable type")
    value = normalize_ioc(kind, value)
    cache_key = f"{kind}:{value}:{'ext' if external else 'local'}"[:300]
    cached = db.get(EnrichmentCache, cache_key)
    if cached is not None and as_utc(cached.expires_at) > utcnow():
        return {**cached.data, "cached": True}

    result: dict[str, Any] = {"type": kind, "value": value}
    if kind in ("ipv4", "ipv6"):
        result["ip"] = _ip_info(value)
    now = utcnow()
    iocs = db.scalars(
        select(Ioc).where(Ioc.type == kind, Ioc.value == value, (Ioc.expires_at.is_(None)) | (Ioc.expires_at > now))
    ).all()
    result["threat_intel"] = [
        {"source": i.source, "confidence": i.confidence, "severity": i.severity, "description": i.description} for i in iocs
    ]
    try:
        result["sightings"] = _sightings(db, kind, value)
    except Exception:  # JSON path operators differ across databases
        result["sightings"] = {}
    if external:
        if kind in ("ipv4", "ipv6"):
            geo = _geoip(settings, value)
            if geo:
                result["geoip"] = geo
        vt = _virustotal(settings, kind, value)
        if vt is not None:
            result["virustotal"] = vt
    verdict = "malicious" if iocs or (result.get("virustotal") or {}).get("malicious", 0) >= 3 else "unknown"
    result["verdict"] = verdict

    if cached is None:
        cached = EnrichmentCache(key=cache_key, data=result, expires_at=now + CACHE_TTL)
        db.add(cached)
    else:
        cached.data = result
        cached.expires_at = now + CACHE_TTL
    db.commit()
    return {**result, "cached": False}
