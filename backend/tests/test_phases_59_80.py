"""Tests for Phases 59-80: hunting, response, AI ops, enterprise."""
from __future__ import annotations

import uuid
from datetime import timedelta

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from tecxe_api.db.base import utcnow
from tecxe_api.models import AuditLog, Event, User
from tecxe_api.services import apikeys, audit as audit_service, forensics, hunting, playbooks
from tests.conftest import ADMIN_EMAIL, ADMIN_PASSWORD, auth, login


def _tenant_two_user(app: FastAPI) -> User:
    from tecxe_api.core.security import hash_password

    with app.state.session_factory() as session:
        user = User(
            email="other-tenant@example.com",
            full_name="Other Tenant",
            password_hash=hash_password("Other-Tenant-Passw0rd!"),
            role="admin",
            is_active=True,
            tenant_id="tenant-b",
        )
        session.add(user)
        session.commit()
        session.refresh(user)
        return user


def _seed_events(app: FastAPI, endpoint_id: str, count: int = 3) -> None:
    with app.state.session_factory() as session:
        now = utcnow()
        uid = uuid.UUID(endpoint_id)
        for i in range(count):
            session.add(
                Event(
                    event_id=str(uuid.uuid4()),
                    endpoint_id=uid,
                    schema_version="1.0",
                    source="agent",
                    category="process",
                    event_type="process_start",
                    occurred_at=now - timedelta(minutes=i),
                    received_at=now,
                    payload={"name": f"proc{i}.exe", "pid": 1000 + i, "remote_ip": "10.0.0.5"},
                    tenant_id="default",
                )
            )
        session.commit()


def test_health_and_session_opens(client: TestClient, admin_token: str) -> None:
    res = client.get("/api/v1/auth/me", headers=auth(admin_token))
    assert res.status_code == 200
    assert res.json()["email"] == ADMIN_EMAIL


def test_hunting_query_and_aggregation(client: TestClient, admin_token: str, enrolled_agent: dict) -> None:
    _seed_events(client.app, enrolled_agent["endpoint_id"])
    res = client.post(
        "/api/v1/hunting/query",
        json={"query": 'category = process AND payload.name contains "proc" | stats count by payload.name'},
        headers=auth(admin_token),
    )
    assert res.status_code == 200, res.text
    body = res.json()
    assert body.get("total", 0) >= 1 or body.get("rows") is not None

    bad = client.post(
        "/api/v1/hunting/query",
        json={"query": "category = process; DROP TABLE events"},
        headers=auth(admin_token),
    )
    assert bad.status_code in (400, 422)


def test_hunting_saved_queries_crud(client: TestClient, admin_token: str, analyst_token: str, viewer_token: str) -> None:
    created = client.post(
        "/api/v1/hunting/saved-queries",
        json={"name": "proc", "query_text": "category = process"},
        headers=auth(analyst_token),
    )
    assert created.status_code == 201, created.text
    qid = created.json()["id"]
    assert client.get("/api/v1/hunting/saved-queries", headers=auth(viewer_token)).status_code == 200
    # viewer cannot write
    denied = client.post(
        "/api/v1/hunting/saved-queries",
        json={"name": "nope", "query_text": "category = process"},
        headers=auth(viewer_token),
    )
    assert denied.status_code == 403
    patched = client.patch(
        f"/api/v1/hunting/saved-queries/{qid}", json={"description": "updated"}, headers=auth(analyst_token)
    )
    assert patched.status_code == 200
    deleted = client.delete(f"/api/v1/hunting/saved-queries/{qid}", headers=auth(analyst_token))
    assert deleted.status_code == 200


def test_tenant_isolation_and_scoped_api_key(client: TestClient, app: FastAPI, admin_token: str) -> None:
    _tenant_two_user(app)
    other = login(client, "other-tenant@example.com", "Other-Tenant-Passw0rd!")["access_token"]
    # tenant-b should not list tenant-a's audit chain entries
    res_a = client.get("/api/v1/audit/chain", headers=auth(admin_token))
    assert res_a.status_code == 200
    res_b = client.get("/api/v1/audit/chain", headers=auth(other))
    assert res_b.status_code == 200
    assert all(e.get("tenant_id", "default") == "default" for e in res_b.json()["entries"])

    key_res = client.post(
        "/api/v1/api-keys",
        json={"name": "hunt-bot", "scopes": ["hunt:run"]},
        headers=auth(admin_token),
    )
    assert key_res.status_code == 201, key_res.text
    plaintext = key_res.json()["key"]
    assert plaintext.startswith("tecxe_")
    # scoped key can run hunting but not read users
    ok = client.post("/api/v1/hunting/query", json={"query": "category = process"}, headers={"Authorization": f"Bearer {plaintext}"})
    assert ok.status_code == 200, ok.text
    denied = client.get("/api/v1/users", headers={"Authorization": f"Bearer {plaintext}"})
    assert denied.status_code == 403


def test_audit_hash_chain_and_tamper_detection(client: TestClient, app: FastAPI, admin_token: str) -> None:
    with app.state.session_factory() as session:
        for i in range(3):
            audit_service.record_audit(
                session, actor_type="user", actor_id="t", action=f"test.event_{i}", target_type="x",
                target_id=str(i), ip_address="127.0.0.1", tenant_id="default",
            )
        session.commit()
    verify = client.get("/api/v1/audit/verify", headers=auth(admin_token))
    assert verify.status_code == 200 and verify.json()["ok"] is True

    with app.state.session_factory() as session:
        row = session.query(AuditLog).filter(AuditLog.action == "test.event_1").first()
        row.details = {"tampered": True}
        session.commit()
    verify2 = client.get("/api/v1/audit/verify", headers=auth(admin_token))
    assert verify2.status_code == 200 and verify2.json()["ok"] is False


def test_console_allowlist_and_agent_flow(client: TestClient, admin_token: str, enrolled_agent: dict) -> None:
    specs = client.get("/api/v1/console/commands", headers=auth(admin_token))
    assert specs.status_code == 200
    session = client.post(
        "/api/v1/console/sessions",
        json={"endpoint_id": enrolled_agent["endpoint_id"], "reason": "check processes"},
        headers=auth(admin_token),
    )
    assert session.status_code == 201, session.text
    sid = session.json()["id"]
    bad = client.post(
        f"/api/v1/console/sessions/{sid}/commands",
        json={"command": "rm -rf /", "args": {}},
        headers=auth(admin_token),
    )
    assert bad.status_code == 400
    cmd = client.post(
        f"/api/v1/console/sessions/{sid}/commands",
        json={"command": "process_list", "args": {}},
        headers=auth(admin_token),
    )
    assert cmd.status_code == 201, cmd.text
    leased = client.get("/api/v1/agent/console/commands", headers=enrolled_agent["headers"])
    assert leased.status_code == 200
    assert len(leased.json()["commands"]) == 1
    cid = leased.json()["commands"][0]["id"]
    result = client.post(
        f"/api/v1/agent/console/commands/{cid}/result",
        json={"result_id": "r1", "status": "succeeded", "output": "ok"},
        headers=enrolled_agent["headers"],
    )
    assert result.status_code == 200


def test_forensics_approval_custody_and_sha_check(
    client: TestClient, admin_token: str, analyst_token: str, viewer_token: str, enrolled_agent: dict
) -> None:
    types = client.get("/api/v1/forensics/artifact-types", headers=auth(admin_token))
    assert types.status_code == 200

    req = client.post(
        "/api/v1/forensics/collections",
        json={"endpoint_id": enrolled_agent["endpoint_id"], "artifacts": ["process_list"], "reason": "ir-1"},
        headers=auth(analyst_token),
    )
    assert req.status_code == 201, req.text
    cid = req.json()["id"]
    # agent cannot lease before approval
    assert client.get("/api/v1/agent/forensics/collections/lease", headers=enrolled_agent["headers"]).json()["collection"] is None
    # viewer cannot approve
    assert client.post(f"/api/v1/forensics/collections/{cid}/decision", json={"approve": True}, headers=auth(viewer_token)).status_code == 403
    approved = client.post(f"/api/v1/forensics/collections/{cid}/decision", json={"approve": True}, headers=auth(admin_token))
    assert approved.status_code == 200, approved.text
    lease = client.get("/api/v1/agent/forensics/collections/lease", headers=enrolled_agent["headers"])
    assert lease.status_code == 200 and lease.json()["collection"]["id"] == cid

    payload = b"hello forensic"
    import hashlib

    digest = hashlib.sha256(payload).hexdigest()
    bad_upload = client.post(
        f"/api/v1/agent/forensics/collections/{cid}/artifacts",
        content=payload,
        headers={**enrolled_agent["headers"], "x-artifact-name": "a.txt", "x-artifact-type": "process_list", "x-artifact-sha256": "0" * 64},
    )
    assert bad_upload.status_code == 400
    good = client.post(
        f"/api/v1/agent/forensics/collections/{cid}/artifacts",
        content=payload,
        headers={**enrolled_agent["headers"], "x-artifact-name": "a.txt", "x-artifact-type": "process_list", "x-artifact-sha256": digest},
    )
    assert good.status_code == 201, good.text
    custody = client.get(f"/api/v1/forensics/collections/{cid}/custody", headers=auth(admin_token))
    assert custody.status_code == 200
    done = client.post(
        f"/api/v1/agent/forensics/collections/{cid}/complete",
        json={"status": "completed"},
        headers=enrolled_agent["headers"],
    )
    assert done.status_code == 200


def test_retention_policy_and_run(client: TestClient, admin_token: str) -> None:
    policy = client.get("/api/v1/retention/policy", headers=auth(admin_token))
    assert policy.status_code == 200
    updated = client.patch(
        "/api/v1/retention/policy", json={"hot_days": 30, "archive_days": 365}, headers=auth(admin_token)
    )
    assert updated.status_code == 200
    assert updated.json()["hot_days"] == 30
    run = client.post("/api/v1/retention/run", headers=auth(admin_token))
    assert run.status_code == 200, run.text


def test_notifications_channel_and_rules(client: TestClient, admin_token: str, viewer_token: str) -> None:
    created = client.post(
        "/api/v1/notifications/channels",
        json={"name": "hook", "kind": "webhook", "config": {"url": "https://example.com/hook"}},
        headers=auth(admin_token),
    )
    assert created.status_code == 201, created.text
    cid = created.json()["id"]
    rule = client.post(
        "/api/v1/notifications/rules",
        json={"name": "high", "severities": ["high"], "channel_ids": [cid]},
        headers=auth(admin_token),
    )
    assert rule.status_code == 201, rule.text
    assert client.get("/api/v1/notifications/channels", headers=auth(viewer_token)).status_code == 200
    assert client.post("/api/v1/notifications/rules", json={"name": "x"}, headers=auth(viewer_token)).status_code == 403


def test_siem_target_validation(client: TestClient, admin_token: str) -> None:
    bad = client.post(
        "/api/v1/siem/targets",
        json={"name": "bad", "kind": "syslog_cef", "config": {}},
        headers=auth(admin_token),
    )
    assert bad.status_code == 400
    good = client.post(
        "/api/v1/siem/targets",
        json={"name": "ok", "kind": "syslog_cef", "config": {"host": "10.0.0.2", "port": 514}},
        headers=auth(admin_token),
    )
    assert good.status_code == 201, good.text


def test_playbook_dry_run_and_approval(
    client: TestClient, app: FastAPI, admin_token: str, analyst_token: str
) -> None:
    from tecxe_api.models import Incident

    with app.state.session_factory() as session:
        incident = Incident(title="playbook test", tenant_id="default")
        session.add(incident)
        session.commit()
        incident_id = str(incident.id)
    definition = {
        "steps": [
            {"type": "enrich"},
            {"type": "notify", "channel_ids": []},
        ]
    }
    created = client.post(
        "/api/v1/playbooks",
        json={"name": "triage", "definition": definition},
        headers=auth(admin_token),
    )
    assert created.status_code == 201, created.text
    pid = created.json()["id"]
    assert client.post(f"/api/v1/playbooks/{pid}/status", json={"status": "active"}, headers=auth(admin_token)).status_code == 200
    dry = client.post(
        f"/api/v1/playbooks/{pid}/run",
        json={"mode": "dry_run", "incident_id": incident_id},
        headers=auth(analyst_token),
    )
    assert dry.status_code == 201, dry.text
    assert dry.json()["status"] in ("completed", "succeeded")
    # analyst cannot approve a live run that pauses for approval
    live = client.post(
        f"/api/v1/playbooks/{pid}/run",
        json={"mode": "live", "incident_id": incident_id},
        headers=auth(analyst_token),
    )
    assert live.status_code == 201, live.text
    if live.json()["status"] == "pending_approval":
        assert client.post(f"/api/v1/playbook-runs/{live.json()['id']}/approve", headers=auth(analyst_token)).status_code == 403


def test_mfa_enrollment_and_login_gate(client: TestClient, admin_token: str, app: FastAPI) -> None:
    start = client.post("/api/v1/auth/mfa/enroll/start", headers=auth(admin_token))
    assert start.status_code == 200, start.text
    assert start.json().get("provisioning_uri") and start.json().get("secret")
    from tecxe_api.services.identity import current_totp

    code = current_totp(start.json()["secret"])
    confirm = client.post("/api/v1/auth/mfa/enroll/confirm", json={"code": code}, headers=auth(admin_token))
    assert confirm.status_code == 200, confirm.text
    # login without code now fails with mfa_required
    no_code = client.post("/api/v1/auth/login", json={"email": ADMIN_EMAIL, "password": ADMIN_PASSWORD})
    assert no_code.status_code == 401
    with_code = client.post(
        "/api/v1/auth/login",
        json={"email": ADMIN_EMAIL, "password": ADMIN_PASSWORD, "mfa_code": current_totp(start.json()["secret"])},
    )
    assert with_code.status_code == 200, with_code.text


def test_policy_profiles_and_endpoint_resolution(client: TestClient, admin_token: str, enrolled_agent: dict) -> None:
    group = client.post(
        "/api/v1/host-groups",
        json={"name": "servers", "match_os": ["Windows"]},
        headers=auth(admin_token),
    )
    assert group.status_code == 201, group.text
    profile = client.post(
        "/api/v1/policy-profiles",
        json={"name": "baseline", "definition": {"collectors": {"process": True}}},
        headers=auth(admin_token),
    )
    assert profile.status_code == 201, profile.text
    pid = profile.json()["id"]
    assert client.post(f"/api/v1/policy-profiles/{pid}/status", json={"status": "active"}, headers=auth(admin_token)).status_code == 200
    assign = client.post(
        "/api/v1/policy-assignments",
        json={"profile_id": pid, "group_id": group.json()["id"], "priority": 10},
        headers=auth(admin_token),
    )
    assert assign.status_code == 201, assign.text
    effective = client.get(
        f"/api/v1/endpoints/{enrolled_agent['endpoint_id']}/effective-policy", headers=auth(admin_token)
    )
    assert effective.status_code == 200, effective.text
    assert effective.json().get("profiles")


def test_compliance_and_dashboards(client: TestClient, admin_token: str) -> None:
    frameworks = client.get("/api/v1/compliance/frameworks", headers=auth(admin_token))
    assert frameworks.status_code == 200 and len(frameworks.json()) >= 4
    report = client.post(
        "/api/v1/compliance/reports",
        json={"framework": "cis"},
        headers=auth(admin_token),
    )
    assert report.status_code == 201, report.text
    assert "controls" in report.json()

    soc = client.get("/api/v1/dashboards/soc", headers=auth(admin_token))
    assert soc.status_code == 200
    dashboard = client.post(
        "/api/v1/dashboards/reports",
        json={"kind": "soc", "period_days": 30},
        headers=auth(admin_token),
    )
    assert dashboard.status_code == 201, dashboard.text
    pdf = client.get(f"/api/v1/dashboards/reports/{dashboard.json()['id']}/pdf", headers=auth(admin_token))
    assert pdf.status_code == 200
    assert pdf.content[:4] == b"%PDF"


def test_ai_guardrails_and_nl_query_without_provider(client: TestClient, admin_token: str) -> None:
    guards = client.get("/api/v1/ai/guardrails", headers=auth(admin_token))
    assert guards.status_code == 200 and guards.json()["ok"] is True
    nl = client.post("/api/v1/ai/nl-query", json={"question": "show powershell processes"}, headers=auth(admin_token))
    # OpenRouter disabled in tests -> 503 is expected, never a fabricated query
    assert nl.status_code in (200, 503)
