"""Phases 54-55: threat intel feed ingestion and retroactive IOC matching.

Feeds are fetched by the background job worker (no extra service). Formats:
- txt:  one indicator per line (`#` comments allowed); type auto-detected or `default_type`
- csv:  first column that classifies as an indicator is used (abuse.ch / URLhaus style)
- stix: STIX 2.1 bundle; `indicator` objects with simple `[type:prop = 'value']` patterns

Imports are bounded (MAX_IOCS_PER_FEED) and stream line by line, so a large
feed does not load fully into memory. When new indicators arrive, a retro
job scans the last RETRO_DAYS of events and raises alerts for past hits.
"""

from __future__ import annotations

import csv
import json
import re
from collections.abc import Iterable, Iterator
from datetime import timedelta
from typing import Any

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session
from sqlalchemy.orm.attributes import flag_modified

from tecxe_api.db.base import as_utc, utcnow
from tecxe_api.models import Endpoint, Event, IntelFeed, Ioc
from tecxe_api.services import jobs
from tecxe_api.services.annotate import (
    apply_ioc_matches,
    classify,
    match_iocs,
    normalize_ioc,
    observables,
)

MAX_IOCS_PER_FEED = 100_000
MAX_FEED_BYTES = 50 * 1024 * 1024
RETRO_DAYS = 7
RETRO_MAX_EVENTS = 50_000

_STIX_PATTERN = re.compile(
    r"\[(?P<obj>[\w-]+):(?P<prop>[\w.'\-]+)\s*=\s*'(?P<value>[^']+)'\]"
)
_STIX_TYPES = {
    "file:hashes.'SHA-256'": "sha256",
    "file:hashes.SHA-256": "sha256",
    "file:hashes.'SHA-1'": "sha1",
    "file:hashes.MD5": "md5",
    "file:hashes.'MD5'": "md5",
    "ipv4-addr:value": "ipv4",
    "ipv6-addr:value": "ipv6",
    "domain-name:value": "domain",
    "url:value": "url",
}


def parse_txt(text: Iterable[str], default_type: str | None) -> Iterator[tuple[str, str, str]]:
    for line in text:
        value = line.split("#", 1)[0].strip()
        if not value:
            continue
        kind = classify(value) or default_type
        if kind:
            yield kind, normalize_ioc(kind, value), ""


def parse_csv(text: str) -> Iterator[tuple[str, str, str]]:
    lines = (line for line in text.splitlines() if line and not line.startswith("#"))
    for row in csv.reader(lines):
        for cell in row:
            kind = classify(cell.strip().strip('"'))
            if kind:
                yield kind, normalize_ioc(kind, cell.strip().strip('"')), ""
                break


def parse_stix(text: str) -> Iterator[tuple[str, str, str]]:
    doc = json.loads(text)
    objects = doc.get("objects", []) if isinstance(doc, dict) else []
    for obj in objects:
        if not isinstance(obj, dict) or obj.get("type") != "indicator":
            continue
        for m in _STIX_PATTERN.finditer(str(obj.get("pattern", ""))):
            kind = _STIX_TYPES.get(f"{m.group('obj')}:{m.group('prop')}")
            if kind:
                yield kind, normalize_ioc(kind, m.group("value")), str(obj.get("name") or "")[:500]


def parse_feed(fmt: str, text: str, default_type: str | None = None) -> Iterator[tuple[str, str, str]]:
    if fmt == "txt":
        return parse_txt(text.splitlines(), default_type)
    if fmt == "csv":
        return parse_csv(text)
    if fmt == "stix":
        return parse_stix(text)
    raise ValueError(f"unsupported feed format: {fmt}")


def upsert_iocs(
    db: Session,
    items: Iterable[tuple[str, str, str]],
    *,
    source: str,
    confidence: int = 70,
    severity: str = "high",
    ttl_days: int | None = 30,
) -> tuple[int, int]:
    """Insert or refresh IOCs. Returns (total, new)."""
    now = utcnow()
    expires = now + timedelta(days=ttl_days) if ttl_days else None
    total = new = 0
    batch: dict[tuple[str, str], str] = {}

    def flush() -> None:
        nonlocal new
        if not batch:
            return
        existing = {
            (r.type, r.value): r
            for r in db.scalars(
                select(Ioc).where(Ioc.source == source, Ioc.value.in_([v for _, v in batch]))
            ).all()
        }
        for (kind, value), desc in batch.items():
            row = existing.get((kind, value))
            if row is None:
                db.add(
                    Ioc(type=kind, value=value, source=source, confidence=confidence, severity=severity,
                        description=desc, expires_at=expires, last_seen_in_feed=now)
                )
                new += 1
            else:
                row.expires_at = expires
                row.last_seen_in_feed = now
        db.flush()
        batch.clear()

    seen: set[tuple[str, str]] = set()
    for kind, value, desc in items:
        if total >= MAX_IOCS_PER_FEED:
            break
        if len(value) > 1000 or (kind, value) in seen:
            continue
        seen.add((kind, value))
        batch[(kind, value)] = desc
        total += 1
        if len(batch) >= 1000:
            flush()
    flush()
    return total, new


def fetch_feed(db: Session, feed: IntelFeed, client: httpx.Client | None = None) -> tuple[int, int]:
    own = client is None
    client = client or httpx.Client(timeout=60, follow_redirects=True)
    try:
        with client.stream("GET", feed.url) as resp:
            resp.raise_for_status()
            chunks: list[bytes] = []
            size = 0
            for chunk in resp.iter_bytes():
                size += len(chunk)
                if size > MAX_FEED_BYTES:
                    raise ValueError("feed exceeds size limit")
                chunks.append(chunk)
        text = b"".join(chunks).decode("utf-8", "replace")
    finally:
        if own:
            client.close()
    total, new = upsert_iocs(
        db,
        parse_feed(feed.format, text, feed.default_type),
        source=f"feed:{feed.name}",
        confidence=feed.confidence,
        ttl_days=feed.ttl_days,
    )
    feed.last_fetched_at = utcnow()
    feed.last_count = total
    feed.last_status = f"ok: {total} indicators ({new} new)"
    return total, new


def retro_match(db: Session, days: int = RETRO_DAYS) -> dict[str, int]:
    """Phase 55: re-check recent events against current IOCs and alert on past hits."""
    from tecxe_api.services.detection_engine import evaluate_events

    since = utcnow() - timedelta(days=days)
    events = db.scalars(
        select(Event).where(Event.received_at >= since).order_by(Event.received_at.desc()).limit(RETRO_MAX_EVENTS)
    ).all()
    candidates = [e for e in events if "ioc_matches" not in (e.payload or {})]
    obs = {o for e in candidates for o in observables(e.payload or {})}
    if not obs:
        return {"scanned": len(events), "hits": 0, "alerts": 0}
    matches = match_iocs(db, obs)
    hit_events = [e for e in candidates if any(o in matches for o in observables(e.payload or {}))]
    apply_ioc_matches(hit_events, matches)
    for e in hit_events:
        flag_modified(e, "payload")
    db.commit()
    alerts = 0
    by_endpoint: dict[Any, list[Event]] = {}
    for e in hit_events:
        by_endpoint.setdefault(e.endpoint_id, []).append(e)
    for endpoint_id, evs in by_endpoint.items():
        endpoint = db.get(Endpoint, endpoint_id)
        if endpoint is not None:
            alerts += sum(1 for o in evaluate_events(db, endpoint, evs) if o.alert_created)
    return {"scanned": len(events), "hits": len(hit_events), "alerts": alerts}


# ------------------------------------------------------------------ jobs
@jobs.register("intel.refresh_feeds")
def _refresh_feeds(db: Session, payload: dict) -> None:
    now = utcnow()
    any_new = False
    for feed in db.scalars(select(IntelFeed).where(IntelFeed.enabled.is_(True))).all():
        due = feed.last_fetched_at is None or (
            now - as_utc(feed.last_fetched_at) >= timedelta(hours=feed.interval_hours)
        )
        if not due and not payload.get("force"):
            continue
        try:
            _total, new = fetch_feed(db, feed)
            any_new = any_new or new > 0
        except Exception as exc:  # one bad feed must not stop the others
            feed.last_fetched_at = now
            feed.last_status = f"error: {type(exc).__name__}"[:200]
        db.commit()
    if any_new:
        jobs.enqueue(db, "intel.retro_match", {})
        db.commit()


@jobs.register("intel.retro_match")
def _retro(db: Session, payload: dict) -> None:
    retro_match(db, int(payload.get("days", RETRO_DAYS)))


@jobs.register("intel.expire")
def _expire(db: Session, payload: dict) -> None:
    for row in db.scalars(select(Ioc).where(Ioc.expires_at.is_not(None), Ioc.expires_at < utcnow())).all():
        db.delete(row)
