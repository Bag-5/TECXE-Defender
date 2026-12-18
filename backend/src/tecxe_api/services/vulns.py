"""Phase 57: match software inventory to known vulnerabilities via OSV.dev.

- Runs as the `vuln.scan` background job, and only when `VULN_SCAN_ENABLED=true`
  (it calls the public OSV API).
- OSV covers Linux distribution packages (Debian, Ubuntu, Alpine, Rocky...) well.
  Windows and macOS desktop applications have no OSV ecosystem, so they are
  listed in the inventory but not matched; that limitation is reported in the
  API response.
- Requests are batched (querybatch, 500 per call); vulnerability details are
  cached in `enrichment_cache` so each advisory is fetched once.
"""

from __future__ import annotations

from datetime import timedelta
from typing import Any

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from tecxe_api.db.base import as_utc, utcnow
from tecxe_api.models import EnrichmentCache, SoftwareItem, Vulnerability
from tecxe_api.services import jobs

OSV_BATCH = "https://api.osv.dev/v1/querybatch"
OSV_VULN = "https://api.osv.dev/v1/vulns/"
SUPPORTED_PREFIXES = ("Debian", "Ubuntu", "Alpine", "Rocky Linux", "AlmaLinux", "Red Hat", "SUSE", "openSUSE")
MAX_DETAIL_FETCHES = 200


def _severity_from_cvss(score: float | None) -> str:
    if score is None:
        return "medium"
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    return "low"


def _parse_cvss(vuln: dict[str, Any]) -> float | None:
    for sev in vuln.get("severity") or []:
        score = str(sev.get("score", ""))
        try:
            return float(score)
        except ValueError:
            pass
    db_specific = vuln.get("database_specific") or {}
    label = str(db_specific.get("severity", "")).lower()
    return {"critical": 9.5, "high": 7.5, "moderate": 5.5, "medium": 5.5, "low": 2.5}.get(label)


def _vuln_details(db: Session, client: httpx.Client, vuln_id: str, budget: list[int]) -> dict[str, Any]:
    key = f"osv:{vuln_id}"[:300]
    cached = db.get(EnrichmentCache, key)
    if cached is not None and as_utc(cached.expires_at) > utcnow():
        return cached.data
    if budget[0] <= 0:
        return {"id": vuln_id}
    budget[0] -= 1
    try:
        resp = client.get(OSV_VULN + vuln_id)
        resp.raise_for_status()
        data = resp.json()
    except (httpx.HTTPError, ValueError):
        return {"id": vuln_id}
    detail = {
        "id": vuln_id,
        "summary": str(data.get("summary") or data.get("details") or "")[:1000],
        "aliases": list(data.get("aliases") or [])[:10],
        "cvss": _parse_cvss(data),
    }
    if cached is None:
        db.add(EnrichmentCache(key=key, data=detail, expires_at=utcnow() + timedelta(days=7)))
    else:
        cached.data, cached.expires_at = detail, utcnow() + timedelta(days=7)
    return detail


def scan(db: Session, client: httpx.Client | None = None) -> dict[str, int]:
    items = [
        i for i in db.scalars(select(SoftwareItem)).all()
        if i.version and i.ecosystem.startswith(SUPPORTED_PREFIXES)
    ]
    own = client is None
    client = client or httpx.Client(timeout=60)
    found = 0
    budget = [MAX_DETAIL_FETCHES]
    try:
        for start in range(0, len(items), 500):
            chunk = items[start : start + 500]
            body = {"queries": [{"package": {"name": i.name, "ecosystem": i.ecosystem}, "version": i.version} for i in chunk]}
            resp = client.post(OSV_BATCH, json=body)
            resp.raise_for_status()
            for item, res in zip(chunk, resp.json().get("results") or [], strict=False):
                for v in (res or {}).get("vulns") or []:
                    detail = _vuln_details(db, client, str(v.get("id")), budget)
                    row = db.scalar(
                        select(Vulnerability).where(
                            Vulnerability.endpoint_id == item.endpoint_id,
                            Vulnerability.vuln_id == detail["id"],
                            Vulnerability.software_name == item.name,
                            Vulnerability.software_version == item.version,
                        )
                    )
                    if row is None:
                        row = Vulnerability(
                            endpoint_id=item.endpoint_id, software_name=item.name, software_version=item.version,
                            vuln_id=detail["id"], source="osv",
                        )
                        db.add(row)
                        found += 1
                    row.summary = detail.get("summary", row.summary or "")
                    row.aliases = detail.get("aliases", row.aliases or [])
                    row.cvss = detail.get("cvss", row.cvss)
                    row.severity = _severity_from_cvss(row.cvss)
                    row.last_seen = utcnow()
            db.commit()
    finally:
        if own:
            client.close()
    return {"packages_checked": len(items), "new_vulnerabilities": found}


@jobs.register("vuln.scan")
def _scan_job(db: Session, payload: dict) -> None:
    scan(db)
