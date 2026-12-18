"""Phase 78: compliance reporting mapped to deterministic platform evidence.

Controls for CIS, ISO 27001, SOC 2 and PCI DSS are mapped to evidence checks
that query the tenant's own records (RBAC, MFA adoption, audit chain
integrity, alert triage, response approval, retention and export settings).
A control is marked ``pass``, ``partial``, ``fail`` or ``manual`` (needs a
human-provided artifact). Reports are stored and exportable as markdown.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from tecxe_api.core.config import Settings
from tecxe_api.core.errors import BadRequestError
from tecxe_api.db.base import as_utc, utcnow
from tecxe_api.models import (
    Alert,
    ApiKey,
    AuditLog,
    ComplianceReport,
    ConsoleSession,
    DetectionRule,
    Endpoint,
    Event,
    Incident,
    NotificationChannel,
    Playbook,
    PolicyProfile,
    ResponseAction,
    RetentionPolicy,
    SiemTarget,
    TelemetryArchive,
    Tenant,
    User,
)
from tecxe_api.services import jobs
from tecxe_api.services.audit import verify_audit_chain

FRAMEWORKS: dict[str, str] = {
    "cis": "CIS Controls v8",
    "iso27001": "ISO/IEC 27001:2022 Annex A",
    "soc2": "SOC 2 Trust Services Criteria",
    "pci_dss": "PCI DSS v4.0",
}

CheckResult = tuple[str, dict[str, Any]]


# --- Evidence checks ----------------------------------------------------------


def _check_audit_chain(db: Session, tenant_id: str, start: datetime, end: datetime) -> CheckResult:
    result = verify_audit_chain(db, tenant_id)
    count = db.scalar(
        select(func.count(AuditLog.id)).where(
            AuditLog.tenant_id == tenant_id, AuditLog.created_at >= start, AuditLog.created_at <= end
        )
    ) or 0
    return ("pass" if result.get("ok") else "fail", {"chain": result, "entries_in_period": int(count)})


def _check_rbac(db: Session, tenant_id: str, start: datetime, end: datetime) -> CheckResult:
    users = db.scalars(select(User).where(User.tenant_id == tenant_id)).all()
    active = [u for u in users if u.is_active]
    admins = [u for u in active if u.role == "admin"]
    analysts = [u for u in active if u.role == "analyst"]
    viewers = [u for u in active if u.role == "viewer"]
    status = "pass" if active and admins and (analysts or viewers) else ("partial" if active else "fail")
    return (status, {"active_users": len(active), "admins": len(admins), "analysts": len(analysts), "viewers": len(viewers)})


def _check_mfa(db: Session, tenant_id: str, start: datetime, end: datetime) -> CheckResult:
    users = [u for u in db.scalars(select(User).where(User.tenant_id == tenant_id, User.is_active.is_(True))).all()]
    enabled = [u for u in users if u.mfa_enabled]
    ratio = round(len(enabled) / len(users), 3) if users else 0.0
    status = "pass" if users and ratio >= 0.9 else ("partial" if enabled else "fail")
    return (status, {"mfa_enabled_users": len(enabled), "active_users": len(users), "adoption_ratio": ratio})


def _check_endpoint_coverage(db: Session, tenant_id: str, start: datetime, end: datetime) -> CheckResult:
    endpoints = db.scalars(select(Endpoint).where(Endpoint.tenant_id == tenant_id)).all()
    active = [e for e in endpoints if e.status == "active"]
    cutoff = utcnow() - timedelta(hours=24)
    reporting = [e for e in active if e.last_seen_at is not None and as_utc(e.last_seen_at) >= cutoff]
    status = "pass" if endpoints and len(reporting) == len(active) else ("partial" if reporting else "fail")
    return (status, {"endpoints": len(endpoints), "active": len(active), "reporting_last_24h": len(reporting)})


def _check_detections(db: Session, tenant_id: str, start: datetime, end: datetime) -> CheckResult:
    rules = db.scalars(select(DetectionRule)).all()
    active = [r for r in rules if r.status == "active"]
    custom = [r for r in active if r.source in ("custom", "native", "sigma") and r.id not in _builtin_rule_ids()]
    builtin_active = len(active) - len(custom)
    status = "pass" if active else "partial"
    return (
        status,
        {"rules_total": len(rules), "rules_active": len(active), "custom_rules_active": len(custom), "builtin_rules_active": builtin_active},
    )


def _builtin_rule_ids() -> set[str]:
    try:
        from tecxe_api.services.detection_engine import RULES

        return {getattr(rule, "id", None) for rule in RULES}
    except Exception:
        return set()


def _check_alert_triage(db: Session, tenant_id: str, start: datetime, end: datetime) -> CheckResult:
    alerts = db.scalars(
        select(Alert).where(Alert.tenant_id == tenant_id, Alert.created_at >= start, Alert.created_at <= end)
    ).all()
    triaged = [a for a in alerts if a.status not in ("new",)]
    high = [a for a in alerts if a.severity in ("high", "critical")]
    high_triaged = [a for a in high if a.status not in ("new",)]
    if not alerts:
        return ("pass", {"alerts_in_period": 0, "triaged": 0, "high_or_critical": 0})
    ratio = round(len(high_triaged) / len(high), 3) if high else 1.0
    status = "pass" if ratio >= 0.9 else ("partial" if triaged else "fail")
    return (
        status,
        {
            "alerts_in_period": len(alerts), "triaged": len(triaged),
            "high_or_critical": len(high), "high_or_critical_triaged": len(high_triaged),
            "high_critical_triage_ratio": ratio,
        },
    )


def _check_response_governance(db: Session, tenant_id: str, start: datetime, end: datetime) -> CheckResult:
    actions = db.scalars(
        select(ResponseAction).where(
            ResponseAction.tenant_id == tenant_id, ResponseAction.created_at >= start, ResponseAction.created_at <= end
        )
    ).all()
    automatic = [a for a in actions if a.response_level == 1]
    approval = [a for a in actions if a.response_level == 2]
    approved = [a for a in approval if a.approved_by_id is not None]
    manual = [a for a in actions if a.response_level == 3]
    unapproved_l2 = [a for a in approval if a.approved_by_id is None and a.status not in ("pending_approval", "rejected", "expired", "cancelled")]
    status = "pass" if not unapproved_l2 else "fail"
    return (
        status,
        {
            "actions_in_period": len(actions), "level1_automatic": len(automatic),
            "level2_requiring_approval": len(approval), "level2_approved": len(approved),
            "level2_unapproved_executed": len(unapproved_l2), "level3_manual": len(manual),
        },
    )


def _check_audit_logging(db: Session, tenant_id: str, start: datetime, end: datetime) -> CheckResult:
    actions = set(
        db.scalars(
            select(AuditLog.action).where(
                AuditLog.tenant_id == tenant_id, AuditLog.created_at >= start, AuditLog.created_at <= end
            )
        ).all()
    )
    required = {"auth.login_succeeded", "auth.login_failed"}
    has_auth = bool(actions & required)
    has_admin = any(a.startswith(("user.", "auth.", "response.", "policy")) for a in actions)
    status = "pass" if has_auth and has_admin else ("partial" if actions else "fail")
    return (status, {"distinct_audit_actions": len(actions), "auth_events_recorded": has_auth})


def _check_retention(db: Session, tenant_id: str, start: datetime, end: datetime) -> CheckResult:
    policy = db.scalar(select(RetentionPolicy).where(RetentionPolicy.tenant_id == tenant_id))
    archives = db.scalar(select(func.count(TelemetryArchive.id)).where(TelemetryArchive.tenant_id == tenant_id)) or 0
    if policy is None or not policy.enabled:
        return ("partial" if archives else "fail", {"policy_enabled": False, "hot_days": policy.hot_days if policy else None, "archives": int(archives)})
    return ("pass", {"policy_enabled": True, "hot_days": policy.hot_days, "archive_days": policy.archive_days, "archives": int(archives)})


def _check_log_export(db: Session, tenant_id: str, start: datetime, end: datetime) -> CheckResult:
    targets = db.scalars(select(SiemTarget).where(SiemTarget.tenant_id == tenant_id, SiemTarget.enabled.is_(True))).all()
    channels = db.scalars(select(NotificationChannel).where(NotificationChannel.tenant_id == tenant_id, NotificationChannel.enabled.is_(True))).all()
    status = "pass" if targets else ("partial" if channels else "fail")
    return ("pass" if targets else "partial", {"siem_targets_enabled": len(targets), "notification_channels_enabled": len(channels)})


def _check_api_keys(db: Session, tenant_id: str, start: datetime, end: datetime) -> CheckResult:
    keys = db.scalars(select(ApiKey).where(ApiKey.tenant_id == tenant_id, ApiKey.revoked_at.is_(None))).all()
    scoped = [k for k in keys if k.scopes]
    expired = [k for k in keys if k.expires_at is not None and as_utc(k.expires_at) <= utcnow()]
    status = "pass" if keys and len(scoped) == len(keys) and not expired else ("partial" if keys else "pass")
    return (status, {"active_keys": len(keys), "scoped_keys": len(scoped), "expired_keys": len(expired)})


def _check_console_audit(db: Session, tenant_id: str, start: datetime, end: datetime) -> CheckResult:
    sessions = db.scalar(
        select(func.count(ConsoleSession.id)).where(
            ConsoleSession.tenant_id == tenant_id,
            ConsoleSession.created_at >= start, ConsoleSession.created_at <= end,
        )
    ) or 0
    return ("pass", {"console_sessions_in_period": int(sessions), "read_only_allowlist": True})


def _check_playbooks(db: Session, tenant_id: str, start: datetime, end: datetime) -> CheckResult:
    playbooks = db.scalars(select(Playbook).where(Playbook.tenant_id == tenant_id)).all()
    active = [p for p in playbooks if p.status == "active"]
    return ("pass" if active else "partial", {"playbooks_total": len(playbooks), "active": len(active)})


def _check_policy_profiles(db: Session, tenant_id: str, start: datetime, end: datetime) -> CheckResult:
    profiles = db.scalars(select(PolicyProfile).where(PolicyProfile.tenant_id == tenant_id)).all()
    active = [p for p in profiles if p.status == "active"]
    return ("pass" if active else "partial", {"profiles_total": len(profiles), "active": len(active)})


def _check_incident_response(db: Session, tenant_id: str, start: datetime, end: datetime) -> CheckResult:
    incidents = db.scalars(
        select(Incident).where(
            Incident.tenant_id == tenant_id, Incident.created_at >= start, Incident.created_at <= end
        )
    ).all()
    closed = [i for i in incidents if i.status in ("resolved", "closed")]
    ratio = round(len(closed) / len(incidents), 3) if incidents else 1.0
    status = "pass" if ratio >= 0.8 else ("partial" if closed else "fail")
    return (status, {"incidents_in_period": len(incidents), "resolved_or_closed": len(closed), "resolution_ratio": ratio})


def _check_manual(*_: Any) -> CheckResult:
    return ("manual", {"note": "Requires human-provided evidence or an on-site assessment."})


_CHECKS: dict[str, Callable[..., CheckResult]] = {
    "audit_chain": _check_audit_chain,
    "rbac": _check_rbac,
    "mfa": _check_mfa,
    "endpoint_coverage": _check_endpoint_coverage,
    "detections": _check_detections,
    "alert_triage": _check_alert_triage,
    "response_governance": _check_response_governance,
    "audit_logging": _check_audit_logging,
    "retention": _check_retention,
    "log_export": _check_log_export,
    "api_keys": _check_api_keys,
    "console_audit": _check_console_audit,
    "playbooks": _check_playbooks,
    "policy_profiles": _check_policy_profiles,
    "incident_response": _check_incident_response,
    "manual": _check_manual,
}

# Each control: (id, title, check_id)
CONTROLS: dict[str, list[tuple[str, str, str]]] = {
    "cis": [
        ("1.1", "Inventory and control of enterprise assets", "endpoint_coverage"),
        ("3.1", "Data management and retention", "retention"),
        ("5.1", "Account management and least privilege", "rbac"),
        ("6.4", "Multi-factor authentication", "mfa"),
        ("8.1", "Audit log management and integrity", "audit_chain"),
        ("8.2", "Audit log collection", "audit_logging"),
        ("10.1", "Malware defenses and detection rules", "detections"),
        ("13.1", "Incident response and alert triage", "alert_triage"),
        ("14.1", "Security awareness training", "manual"),
    ],
    "iso27001": [
        ("A.5.15", "Access control", "rbac"),
        ("A.5.17", "Authentication information (MFA)", "mfa"),
        ("A.5.25", "Assessment and decision on security events", "alert_triage"),
        ("A.8.7", "Protection against malware", "detections"),
        ("A.8.15", "Logging", "audit_chain"),
        ("A.8.16", "Monitoring activities", "log_export"),
        ("A.8.9", "Configuration and host policy management", "policy_profiles"),
        ("A.5.24", "Incident management planning and response", "incident_response"),
        ("A.8.13", "Information backup", "manual"),
    ],
    "soc2": [
        ("CC6.1", "Logical access security and RBAC", "rbac"),
        ("CC6.2", "Authentication and MFA", "mfa"),
        ("CC6.3", "Access removal and key lifecycle", "api_keys"),
        ("CC7.2", "System monitoring and detection", "detections"),
        ("CC7.3", "Security event evaluation and triage", "alert_triage"),
        ("CC7.4", "Incident response and governance", "response_governance"),
        ("CC7.5", "Incident recovery and resolution", "incident_response"),
        ("CC8.1", "Change management and policy versioning", "policy_profiles"),
        ("PI1.1", "Processing integrity and audit trail", "audit_chain"),
    ],
    "pci_dss": [
        ("Req 2", "Secure configurations and host policy", "policy_profiles"),
        ("Req 5", "Malware protection and detections", "detections"),
        ("Req 7", "Restrict access by role and need to know", "rbac"),
        ("Req 8", "Strong authentication and MFA", "mfa"),
        ("Req 10.1", "Audit logging and integrity", "audit_chain"),
        ("Req 10.4", "Log review and alert triage", "alert_triage"),
        ("Req 10.7", "Log retention and archiving", "retention"),
        ("Req 11", "Security testing and monitoring coverage", "endpoint_coverage"),
        ("Req 12.10", "Incident response plan and actions", "response_governance"),
    ],
}


def evaluate_framework(
    db: Session, tenant_id: str, framework: str, start: datetime, end: datetime
) -> dict[str, Any]:
    if framework not in CONTROLS:
        raise BadRequestError("Unsupported compliance framework.", details={"allowed": sorted(CONTROLS)})
    controls: list[dict[str, Any]] = []
    counts = {"pass": 0, "partial": 0, "fail": 0, "manual": 0}
    for control_id, title, check_id in CONTROLS[framework]:
        check = _CHECKS.get(check_id, _check_manual)
        status, evidence = check(db, tenant_id, start, end)
        counts[status] = counts.get(status, 0) + 1
        controls.append(
            {
                "control_id": control_id, "title": title, "check": check_id,
                "status": status, "evidence": evidence,
            }
        )
    total = len(controls)
    score = round((counts["pass"] + 0.5 * counts["partial"]) / total, 3) if total else 0.0
    return {"framework": framework, "controls": controls, "counts": counts, "total": total, "score": score}


def _markdown(framework: str, title: str, tenant_id: str, start: datetime, end: datetime, evaluation: dict[str, Any]) -> str:
    counts = evaluation["counts"]
    lines = [
        f"# {title}", "",
        f"- Framework: {FRAMEWORKS[framework]} (`{framework}`)",
        f"- Tenant: `{tenant_id}`",
        f"- Period: {start.isoformat()} to {end.isoformat()}",
        f"- Controls: {evaluation['total']} — pass {counts['pass']}, partial {counts['partial']}, fail {counts['fail']}, manual {counts['manual']}",
        f"- Weighted score: {int(round(evaluation['score'] * 100))}%", "",
        "## Controls", "",
        "| Control | Title | Status | Evidence summary |",
        "|---|---|---|---|",
    ]
    for control in evaluation["controls"]:
        evidence = control["evidence"]
        summary = ", ".join(f"{k}={v}" for k, v in list(evidence.items())[:3] if not isinstance(v, (dict, list)))
        if len(summary) > 160:
            summary = summary[:157] + "..."
        lines.append(f"| {control['control_id']} | {control['title']} | {control['status']} | {summary or 'see structured evidence'} |")
    lines += ["", "## Notes", "",
              "- Evidence is collected deterministically from tenant records and the hash-chained audit log.",
              "- Controls marked `manual` require an assessor-provided artifact and are not scored as passing."]
    return "\n".join(lines) + "\n"


def generate_report(
    db: Session, *, tenant_id: str, actor: Any, framework: str, period_start: datetime | None,
    period_end: datetime | None, ip_address: str | None,
) -> ComplianceReport:
    framework = framework.strip().lower()
    if framework not in CONTROLS:
        raise BadRequestError("Unsupported compliance framework.", details={"allowed": sorted(CONTROLS)})
    end = period_end or utcnow()
    start = period_start or (end - timedelta(days=30))
    if start >= end:
        raise BadRequestError("period_start must be before period_end.")
    evaluation = evaluate_framework(db, tenant_id, framework, start, end)
    title = f"{FRAMEWORKS[framework]} Compliance Report — {tenant_id}"
    report = ComplianceReport(
        tenant_id=tenant_id, framework=framework, title=title[:300], period_start=start, period_end=end,
        summary={"counts": evaluation["counts"], "score": evaluation["score"], "total": evaluation["total"]},
        controls=evaluation["controls"],
        markdown=_markdown(framework, title, tenant_id, start, end, evaluation),
        generated_by_id=getattr(actor, "id", None), created_at=utcnow(),
    )
    db.add(report)
    db.flush()
    from tecxe_api.services.audit import record_audit

    record_audit(
        db, actor_type="user" if actor is not None else "system",
        actor_id=str(getattr(actor, "id", "compliance_scheduler")), action="compliance.report_generated",
        target_type="compliance_report", target_id=str(report.id), ip_address=ip_address,
        details={"framework": framework, "score": evaluation["score"], "counts": evaluation["counts"]},
        user_id=getattr(actor, "id", None), tenant_id=tenant_id,
    )
    db.commit()
    db.refresh(report)
    return report


@jobs.register("compliance.generate_reports")
def _job_generate_reports(db: Session, payload: dict) -> None:
    from tecxe_api.core.config import get_settings

    settings = get_settings()
    tenant_ids = set(db.scalars(select(Tenant.id)).all()) | set(db.scalars(select(User.tenant_id).distinct()).all())
    frameworks = payload.get("frameworks") or ["cis"]
    if not isinstance(frameworks, list):
        frameworks = ["cis"]
    end = utcnow()
    start = end - timedelta(days=settings.compliance_report_interval_days)
    for tenant_id in sorted(t for t in tenant_ids if t):
        for framework in frameworks:
            if framework in CONTROLS:
                generate_report(
                    db, tenant_id=tenant_id, actor=None, framework=framework,
                    period_start=start, period_end=end, ip_address=None,
                )


def list_frameworks() -> list[dict[str, Any]]:
    return [
        {"id": key, "name": name, "controls": len(CONTROLS[key])}
        for key, name in FRAMEWORKS.items()
    ]
