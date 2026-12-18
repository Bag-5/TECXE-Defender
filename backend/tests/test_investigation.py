from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient

from tecxe_api.detection.rules import RULES
from tests.conftest import auth


def _event(event_type: str, source: str, category: str, payload: dict, occurred_at: datetime | None = None) -> dict:
    return {
        "event_id": str(uuid.uuid4()),
        "schema_version": "1.0",
        "source": source,
        "category": category,
        "event_type": event_type,
        "occurred_at": (occurred_at or datetime.now(timezone.utc)).isoformat(),
        "payload": payload,
    }


def _post_events(client: TestClient, agent: dict, events: list[dict]) -> dict:
    response = client.post(
        "/api/v1/agent/events", headers=agent["headers"], json={"events": events}
    )
    assert response.status_code == 200, response.text
    return response.json()


def test_rule_catalog_is_well_formed() -> None:
    ids = [r.id for r in RULES]
    assert len(ids) == len(set(ids))
    for rule in RULES:
        assert rule.severity in ("informational", "low", "medium", "high", "critical")
        assert 0 <= rule.confidence <= 100
        assert rule.event_types
        assert rule.condition.get("kind") in ("indicator", "threshold", "event_type", "sigma", "sequence")


def test_ingesting_suspicious_process_creates_detections_alerts_and_incident(
    client: TestClient, admin_token: str, enrolled_agent: dict
) -> None:
    event = _event(
        "process.started",
        "process",
        "process",
        {
            "pid": 4242,
            "ppid": 100,
            "name": "powershell.exe",
            "exe": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            "cmdline": "powershell.exe -enc SQBFAFgA",
            "username": "alice",
            "indicators": ["script_engine_encoded_command", "hidden_window_script"],
            "suspicious": True,
        },
    )
    result = _post_events(client, enrolled_agent, [event])
    assert result["accepted"] == 1

    detections = client.get("/api/v1/detections", headers=auth(admin_token)).json()
    rule_ids = {d["rule_id"] for d in detections}
    assert {"TD-PROC-002", "TD-PROC-006"} <= rule_ids
    assert all(d["evidence"]["events"][0]["event_id"] == event["event_id"] for d in detections)
    assert all(d["event_ids"] for d in detections)

    alerts = client.get("/api/v1/alerts", headers=auth(admin_token)).json()
    assert len(alerts) == len(detections)
    assert {a["rule_id"] for a in alerts} == rule_ids
    assert all(a["status"] == "new" for a in alerts)

    # Re-ingesting the same event must not duplicate alerts.
    duplicate = _post_events(client, enrolled_agent, [event])
    assert duplicate["duplicate"] == 1
    assert len(client.get("/api/v1/alerts", headers=auth(admin_token)).json()) == len(alerts)

    incidents = client.get("/api/v1/incidents", headers=auth(admin_token)).json()
    assert len(incidents) == 1
    assert incidents[0]["alert_count"] == len(alerts)
    assert enrolled_agent["endpoint_id"] in [str(e) for e in incidents[0]["endpoint_ids"]]
    assert incidents[0]["severity"] == "high"


def test_severity_and_confidence_are_separate_fields(
    client: TestClient, admin_token: str, enrolled_agent: dict
) -> None:
    _post_events(
        client,
        enrolled_agent,
        [_event("process.started", "process", "process", {"pid": 1, "indicators": ["execution_from_temp_user_writable"]})],
    )
    alert = client.get("/api/v1/alerts", headers=auth(admin_token)).json()[0]
    assert alert["severity"] == "medium"
    assert alert["confidence"] == 62


def test_threshold_bruteforce_rule_fires_once_per_window(
    client: TestClient, admin_token: str, enrolled_agent: dict
) -> None:
    base = datetime.now(timezone.utc)
    events = [
        _event(
            "account.login_failed",
            "account",
            "account",
            {"username": "bob", "event_id": 4625},
            occurred_at=base - timedelta(seconds=30 * i),
        )
        for i in range(5)
    ]
    _post_events(client, enrolled_agent, events)
    alerts = client.get("/api/v1/alerts?rule_id=TD-ACCT-002", headers=auth(admin_token)).json()
    assert len(alerts) == 1
    assert alerts[0]["evidence"]["count"] >= 5


def test_alert_filtering_and_status_workflow(
    client: TestClient, admin_token: str, analyst_token: str, viewer_token: str
) -> None:
    created_token = client.post(
        "/api/v1/enrollment-tokens", json={"label": "flow"}, headers=auth(admin_token)
    ).json()["token"]
    enroll = client.post(
        "/api/v1/agent/enroll",
        json={
            "token": created_token,
            "hostname": "WIN-FLOW",
            "device_id": "flow-device",
            "os_name": "Windows",
            "os_version": "11",
            "architecture": "AMD64",
            "agent_version": "0.1.0",
        },
    ).json()
    headers = {"Authorization": f"Bearer {enroll['endpoint_id']}.{enroll['credential']}"}
    client.post(
        "/api/v1/agent/events",
        headers=headers,
        json={
            "events": [
                _event("process.started", "process", "process", {"pid": 9, "indicators": ["lolbin_download"]}),
                _event("system.autorun_added", "system", "system", {"name": "x", "indicators": ["suspicious_autorun_path"]}),
            ]
        },
    )
    alerts = client.get("/api/v1/alerts", headers=auth(analyst_token)).json()
    # Two single-event alerts plus the Phase 48 "download then persistence" sequence alert.
    assert len(alerts) == 3
    assert {a["rule_id"] for a in alerts} >= {"TD-SEQ-002"}
    assert len(client.get("/api/v1/alerts?category=process", headers=auth(analyst_token)).json()) == 1
    assert len(client.get("/api/v1/alerts?severity=high", headers=auth(analyst_token)).json()) == 2
    assert len(client.get("/api/v1/alerts?status=new", headers=auth(analyst_token)).json()) == 3

    alert_id = alerts[0]["id"]
    ack = client.patch(
        f"/api/v1/alerts/{alert_id}", headers=auth(analyst_token), json={"status": "acknowledged"}
    )
    assert ack.status_code == 200
    assert ack.json()["status"] == "acknowledged"
    assert ack.json()["acknowledged_at"] is not None

    # Viewer cannot mutate alerts.
    denied = client.patch(
        f"/api/v1/alerts/{alert_id}", headers=auth(viewer_token), json={"status": "resolved"}
    )
    assert denied.status_code == 403

    resolved = client.patch(
        f"/api/v1/alerts/{alert_id}", headers=auth(analyst_token), json={"status": "resolved"}
    )
    assert resolved.json()["closed_at"] is not None


def test_correlation_relationships_and_timeline(
    client: TestClient, admin_token: str, enrolled_agent: dict
) -> None:
    base = datetime.now(timezone.utc)
    parent = _event("process.started", "process", "process", {"pid": 1000, "ppid": 4, "name": "winword.exe"}, base)
    child = _event(
        "process.started",
        "process",
        "process",
        {"pid": 1001, "ppid": 1000, "name": "powershell.exe", "indicators": ["office_spawns_shell"]},
        base + timedelta(seconds=5),
    )
    file_evt = _event("file.created", "file", "file", {"pid": 1001, "path": "C:\\Temp\\x.exe"}, base + timedelta(seconds=9))
    net_evt = _event(
        "network.connection_opened",
        "network",
        "network",
        {"pid": 1001, "remote_ip": "203.0.113.5", "remote_port": 4444},
        base + timedelta(seconds=12),
    )
    _post_events(client, enrolled_agent, [parent, child, file_evt, net_evt])

    incident = client.get("/api/v1/incidents", headers=auth(admin_token)).json()[0]
    detail = client.get(f"/api/v1/incidents/{incident['id']}", headers=auth(admin_token))
    assert detail.status_code == 200
    body = detail.json()
    assert body["alert_count"] >= 1
    assert body["technique_hypotheses"]

    timeline_resp = client.get(
        f"/api/v1/incidents/{incident['id']}/timeline", headers=auth(admin_token)
    )
    assert timeline_resp.status_code == 200
    timeline = timeline_resp.json()
    kinds = {item["kind"] for item in timeline["items"]}
    assert {"event", "alert"}.issubset(kinds)
    assert any(item["evidence_class"] == "confirmed_observation" for item in timeline["items"])
    rels = {(r["relationship"], r["basis"]) for r in timeline["relationships"]}
    assert ("spawned_process", "deterministic") in rels
    assert ("process_file_activity", "deterministic") in rels
    assert ("process_network_activity", "deterministic") in rels
    assert any(c["parent"] is not None for c in timeline["process_chains"])
    # Timeline must be chronologically sorted.
    stamps = [item["timestamp"] for item in timeline["items"]]
    assert stamps == sorted(stamps)


def test_incident_notes_reports_export_and_alert_linking(
    client: TestClient, admin_token: str, analyst_token: str
) -> None:
    incident = client.post(
        "/api/v1/incidents",
        headers=auth(analyst_token),
        json={"title": "Manual investigation", "summary": "Created by analyst", "severity": "medium"},
    )
    assert incident.status_code == 201
    incident_id = incident.json()["id"]

    note = client.post(
        f"/api/v1/incidents/{incident_id}/notes",
        headers=auth(analyst_token),
        json={"content": "Reviewed host and confirmed no further spread."},
    )
    assert note.status_code == 201
    assert note.json()["author_email"] == "analyst@example.com"

    updated = client.patch(
        f"/api/v1/incidents/{incident_id}", headers=auth(analyst_token), json={"status": "investigating"}
    )
    assert updated.json()["status"] == "investigating"

    report = client.post(
        f"/api/v1/incidents/{incident_id}/reports",
        headers=auth(analyst_token),
        json={"title": "Round 1"},
    )
    assert report.status_code == 201
    body = report.json()
    assert body["version"] == 1
    assert "Investigation Report" in body["markdown"]
    assert "Reviewed host" in body["markdown"]
    assert body["content"]["incident"]["id"] == incident_id

    second = client.post(
        f"/api/v1/incidents/{incident_id}/reports", headers=auth(analyst_token), json={}
    ).json()
    assert second["version"] == 2

    exported_md = client.get(
        f"/api/v1/reports/{body['id']}/export?format=markdown", headers=auth(analyst_token)
    )
    assert exported_md.status_code == 200
    assert "text/markdown" in exported_md.headers["content-type"]
    exported_json = client.get(
        f"/api/v1/reports/{body['id']}/export?format=json", headers=auth(analyst_token)
    )
    assert exported_json.status_code == 200
    assert exported_json.json()["incident"]["id"] == incident_id

    # Viewer can read reports but cannot write.
    client.post(
        "/api/v1/auth/login", json={"email": "viewer@example.com", "password": "User-Passw0rd-For-Tests!"}
    )
    viewer_token = client.post(
        "/api/v1/auth/login", json={"email": "viewer@example.com", "password": "User-Passw0rd-For-Tests!"}
    ).json()["access_token"]
    assert client.get(f"/api/v1/reports/{body['id']}", headers=auth(viewer_token)).status_code == 200
    assert (
        client.post(f"/api/v1/incidents/{incident_id}/reports", headers=auth(viewer_token), json={}).status_code
        == 403
    )


def test_manual_incident_linking_with_alert(
    client: TestClient, admin_token: str, analyst_token: str, enrolled_agent: dict
) -> None:
    _post_events(
        client,
        enrolled_agent,
        [_event("process.started", "process", "process", {"pid": 7, "indicators": ["uac_bypass_keywords"]})],
    )
    alert = client.get("/api/v1/alerts", headers=auth(analyst_token)).json()[0]
    created = client.post(
        "/api/v1/incidents",
        headers=auth(analyst_token),
        json={"title": "Linked", "alert_ids": [alert["id"]]},
    )
    assert created.status_code == 201
    assert created.json()["alert_count"] == 1
    assert created.json()["alerts"][0]["alert_id"] == alert["id"]
