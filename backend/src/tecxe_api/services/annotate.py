"""Pre-detection annotation of newly ingested events.

- Phase 55: extract observables (hashes, IPs, domains, URLs) and match them
  against active IOCs in one query per batch; matches add `ioc_matches` and
  the `ioc_hash_match` / `ioc_network_match` indicators.
- Phase 49: update per-host behavior baselines and, once a host has finished
  its learning period, flag first-seen processes, destinations and login hours.
- Phase 57: store software inventory snapshots.

Everything is deterministic and uses only the main database.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import func, select, tuple_
from sqlalchemy.orm import Session
from sqlalchemy.orm.attributes import flag_modified

from tecxe_api.db.base import as_utc, utcnow
from tecxe_api.models import BehaviorBaseline, Endpoint, Event, Ioc, SoftwareItem

LEARNING_DAYS = 7
MIN_BASELINE_OBSERVATIONS = 50

_HEX = {32: "md5", 40: "sha1", 64: "sha256"}
_URL_RE = re.compile(r"https?://[^\s'\"<>]{4,500}", re.IGNORECASE)
_DOMAIN_RE = re.compile(r"^(?=.{4,253}$)([a-z0-9-]{1,63}\.)+[a-z]{2,63}$", re.IGNORECASE)


def classify(value: str) -> str | None:
    """Best-effort IOC type detection for one string."""
    v = value.strip()
    if not v:
        return None
    lower = v.lower()
    if len(lower) in _HEX and all(c in "0123456789abcdef" for c in lower):
        return _HEX[len(lower)]
    if lower.startswith(("http://", "https://")):
        return "url"
    try:
        ip = ipaddress.ip_address(v)
        return "ipv4" if ip.version == 4 else "ipv6"
    except ValueError:
        pass
    if _DOMAIN_RE.match(lower):
        return "domain"
    return None


def normalize_ioc(ioc_type: str, value: str) -> str:
    v = value.strip()
    if ioc_type in ("md5", "sha1", "sha256", "domain"):
        return v.lower().rstrip(".")
    if ioc_type == "url":
        return v.rstrip("/")
    return v


def observables(payload: dict[str, Any]) -> set[tuple[str, str]]:
    found: set[tuple[str, str]] = set()
    for key in ("sha256", "sha1", "md5", "sha256_after"):
        val = payload.get(key)
        if isinstance(val, str) and classify(val) in ("md5", "sha1", "sha256"):
            found.add((classify(val) or "", val.lower()))
    for key in ("remote_ip", "ip", "source_ip"):
        val = payload.get(key)
        if isinstance(val, str):
            kind = classify(val)
            if kind in ("ipv4", "ipv6"):
                found.add((kind, val))
    domain = payload.get("domain")
    if isinstance(domain, str) and classify(domain) == "domain":
        found.add(("domain", domain.lower().rstrip(".")))
    for key in ("cmdline", "script", "url"):
        text = payload.get(key)
        if isinstance(text, str):
            for url in _URL_RE.findall(text)[:10]:
                found.add(("url", url.rstrip("/")))
                host = re.sub(r"^https?://", "", url, flags=re.IGNORECASE).split("/")[0].split(":")[0]
                kind = classify(host)
                if kind:
                    found.add((kind, host.lower()))
    return found


def match_iocs(db: Session, values: Iterable[tuple[str, str]]) -> dict[tuple[str, str], list[Ioc]]:
    wanted = list(set(values))
    if not wanted:
        return {}
    now = utcnow()
    result: dict[tuple[str, str], list[Ioc]] = {}
    for start in range(0, len(wanted), 500):
        chunk = wanted[start : start + 500]
        rows = db.scalars(
            select(Ioc).where(
                tuple_(Ioc.type, Ioc.value).in_(chunk),
                (Ioc.expires_at.is_(None)) | (Ioc.expires_at > now),
            )
        ).all()
        for row in rows:
            result.setdefault((row.type, row.value), []).append(row)
    return result


def _add_indicator(payload: dict[str, Any], name: str) -> None:
    current = payload.get("indicators")
    items = list(current) if isinstance(current, list) else []
    if name not in items:
        items.append(name)
    payload["indicators"] = items


def apply_ioc_matches(events: list[Event], matches: dict[tuple[str, str], list[Ioc]]) -> int:
    hits = 0
    for event in events:
        payload = dict(event.payload) if isinstance(event.payload, dict) else {}
        found = [(k, iocs) for k in observables(payload) if (iocs := matches.get(k))]
        if not found:
            continue
        hits += 1
        payload["ioc_matches"] = [
            {"type": k[0], "value": k[1], "source": i.source, "confidence": i.confidence, "description": i.description}
            for k, iocs in found
            for i in iocs[:3]
        ][:10]
        for (kind, _), _iocs in found:
            _add_indicator(payload, "ioc_hash_match" if kind in ("md5", "sha1", "sha256") else "ioc_network_match")
        event.payload = payload
        flag_modified(event, "payload")
    return hits


# ------------------------------------------------------------------ baselines
def _baseline_keys(event: Event) -> list[tuple[str, str]]:
    p = event.payload if isinstance(event.payload, dict) else {}
    if event.event_type == "process.started":
        exe = str(p.get("exe") or p.get("name") or "").lower()
        return [("process", exe[:300])] if exe else []
    if event.event_type == "network.connection_opened":
        ip = str(p.get("remote_ip") or "")
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return []
        if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_multicast:
            return []
        return [("destination", ip)]
    if event.event_type == "account.login_success":
        user = str(p.get("username") or "").lower()
        if user:
            hour = as_utc(event.occurred_at).hour
            return [("login_hour", f"{user}:{hour:02d}")]
    return []


_ANOMALY_INDICATOR = {
    "process": "rare_process_for_host",
    "destination": "new_outbound_destination",
    "login_hour": "unusual_login_hour",
}


def update_baselines(db: Session, endpoint: Endpoint, events: list[Event]) -> int:
    keyed = [(e, k) for e in events for k in _baseline_keys(e)]
    if not keyed:
        return 0
    rows = {
        (r.kind, r.value): r
        for r in db.scalars(
            select(BehaviorBaseline).where(
                BehaviorBaseline.endpoint_id == endpoint.id,
                tuple_(BehaviorBaseline.kind, BehaviorBaseline.value).in_(list({k for _, k in keyed})),
            )
        ).all()
    }
    stats = db.execute(
        select(func.min(BehaviorBaseline.first_seen), func.coalesce(func.sum(BehaviorBaseline.count), 0)).where(
            BehaviorBaseline.endpoint_id == endpoint.id
        )
    ).one()
    oldest: datetime | None = as_utc(stats[0]) if stats[0] else None
    learned = (
        oldest is not None
        and utcnow() - oldest >= timedelta(days=LEARNING_DAYS)
        and int(stats[1]) >= MIN_BASELINE_OBSERVATIONS
    )
    flagged = 0
    for event, (kind, value) in keyed:
        row = rows.get((kind, value))
        when = as_utc(event.occurred_at)
        if row is None:
            if learned:
                payload = dict(event.payload) if isinstance(event.payload, dict) else {}
                _add_indicator(payload, _ANOMALY_INDICATOR[kind])
                payload.setdefault("anomaly", {})["baseline_days"] = (utcnow() - oldest).days if oldest else 0
                event.payload = payload
                flag_modified(event, "payload")
                flagged += 1
            row = BehaviorBaseline(endpoint_id=endpoint.id, kind=kind, value=value, count=0, first_seen=when, last_seen=when)
            db.add(row)
            rows[(kind, value)] = row
        row.count = (row.count or 0) + 1
        row.last_seen = max(as_utc(row.last_seen) or when, when)
    return flagged


# ------------------------------------------------------------------ inventory
def store_inventory(db: Session, endpoint: Endpoint, events: list[Event]) -> int:
    stored = 0
    for event in events:
        if event.event_type != "system.software_inventory":
            continue
        p = event.payload if isinstance(event.payload, dict) else {}
        items = p.get("items") if isinstance(p.get("items"), list) else []
        snapshot = str(p.get("snapshot_id") or "")[:64]
        for item in items[:200]:
            if not isinstance(item, dict) or not item.get("name"):
                continue
            name, version = str(item["name"])[:200], str(item.get("version") or "")[:64]
            row = db.scalar(
                select(SoftwareItem).where(
                    SoftwareItem.endpoint_id == endpoint.id, SoftwareItem.name == name, SoftwareItem.version == version
                )
            )
            if row is None:
                row = SoftwareItem(endpoint_id=endpoint.id, name=name, version=version)
                db.add(row)
            row.vendor = str(item.get("vendor") or "")[:100]
            row.ecosystem = str(item.get("ecosystem") or "")[:64]
            row.snapshot_id = snapshot
            row.seen_at = utcnow()
            stored += 1
    return stored


def annotate_events(db: Session, endpoint: Endpoint, events: list[Event]) -> dict[str, int]:
    if not events:
        return {"ioc_hits": 0, "anomalies": 0, "software": 0}
    all_obs = {o for e in events for o in observables(e.payload if isinstance(e.payload, dict) else {})}
    ioc_hits = apply_ioc_matches(events, match_iocs(db, all_obs)) if all_obs else 0
    anomalies = update_baselines(db, endpoint, events)
    software = store_inventory(db, endpoint, events)
    db.commit()
    return {"ioc_hits": ioc_hits, "anomalies": anomalies, "software": software}
