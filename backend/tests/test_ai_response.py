from __future__ import annotations

import json
import uuid
from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient

from tecxe_api.core.config import Settings
from tecxe_api.services import ai as ai_service
from tests.conftest import auth


def _event(event_type: str, source: str, category: str, payload: dict) -> dict:
    return {
        "event_id": str(uuid.uuid4()),
        "schema_version": "1.0",
        "source": source,
        "category": category,
        "event_type": event_type,
        "occurred_at": datetime.now(timezone.utc).isoformat(),
        "payload": payload,
    }


def _trigger_alert(client: TestClient, agent: dict, rule_indicator: str = "lolbin_download") -> dict:
    client.post(
        "/api/v1/agent/events",
        headers=agent["headers"],
        json={"events": [_event("process.started", "process", "process", {"pid": 55, "indicators": [rule_indicator]})]},
    )
    return client.get("/api/v1/alerts", headers=auth(agent["_admin_token"])).json()[0]


def _setup(client: TestClient, admin_token: str) -> dict:
    token = client.post("/api/v1/enrollment-tokens", json={"label": "ai"}, headers=auth(admin_token)).json()["token"]
    enrolled = client.post(
        "/api/v1/agent/enroll",
        json={
            "token": token,
            "hostname": "AI-HOST",
            "device_id": "ai-device",
            "os_name": "Windows",
            "os_version": "11",
            "architecture": "AMD64",
            "agent_version": "0.1.0",
        },
    ).json()
    return {
        "endpoint_id": enrolled["endpoint_id"],
        "headers": {"Authorization": f"Bearer {enrolled['endpoint_id']}.{enrolled['credential']}"},
        "_admin_token": admin_token,
    }


def test_ai_disabled_by_default_returns_503(client: TestClient, app, admin_token: str) -> None:
    agent = _setup(client, admin_token)
    alert = _trigger_alert(client, agent)
    response = client.post(f"/api/v1/alerts/{alert['id']}/analyze", headers=auth(admin_token))
    assert response.status_code == 503
    assert response.json()["error"]["code"] == "service_unavailable" or response.status_code == 503


def test_ai_primary_success_is_evidence_grounded_and_advisory(
    client: TestClient, app, admin_token: str, monkeypatch
) -> None:
    app.state.settings.openrouter_api_key = "test-key"
    agent = _setup(client, admin_token)
    alert = _trigger_alert(client, agent)
    calls: list[str] = []

    def fake_call(settings, messages, model):
        calls.append(model)
        assert alert["rule_id"] in messages[1]["content"]
        assert alert["event_ids"][0] in messages[1]["content"]
        return (
            json.dumps(
                {
                    "summary": "A process triggered the lolbin download rule.",
                    "what_happened": "Process started with a heuristic indicator.",
                    "why_detected": f"Rule {alert['rule_id']} matched the indicator.",
                    "evidence_referenced": [
                        alert["rule_id"],
                        alert["event_ids"][0],
                        "invented-event-reference",
                    ],
                    "possible_risks": ["Potential payload download"],
                    "investigation_steps": ["Inspect process tree"],
                    "assumptions": ["Indicator reflects real activity"],
                    "confidence_notes": "Based on single telemetry event.",
                    "recommended_containment": ["Review network connections"],
                }
            ),
            None,
            200,
        )

    monkeypatch.setattr(ai_service, "_call_openrouter", fake_call)
    response = client.post(f"/api/v1/alerts/{alert['id']}/analyze", headers=auth(admin_token))
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["status"] == "success"
    assert body["model"] == app.state.settings.openrouter_primary_model
    assert body["fallback_used"] is False
    assert body["result"]["advisory"] is True
    assert body["result"]["ai_generated"] is True
    assert set(body["result"]["evidence_referenced"]) == {
        alert["rule_id"],
        alert["event_ids"][0],
    }
    assert body["result"]["unverified_evidence_references"] == [
        "invented-event-reference"
    ]
    assert calls == [app.state.settings.openrouter_primary_model]

    refreshed = client.get(f"/api/v1/alerts/{alert['id']}", headers=auth(admin_token)).json()
    assert refreshed["ai_analysis"]["summary"].startswith("A process")
    assert refreshed["ai_model"] == app.state.settings.openrouter_primary_model
    # Detection data must remain untouched by AI output.
    assert refreshed["severity"] == alert["severity"]
    assert refreshed["confidence"] == alert["confidence"]
    assert refreshed["status"] == alert["status"]


def test_ai_falls_back_on_primary_failure(client: TestClient, app, admin_token: str, monkeypatch) -> None:
    app.state.settings.openrouter_api_key = "test-key"
    agent = _setup(client, admin_token)
    alert = _trigger_alert(client, agent)
    calls: list[str] = []

    def fake_call(settings, messages, model):
        calls.append(model)
        if model == settings.openrouter_primary_model:
            return None, "provider returned HTTP 429", 429
        return json.dumps({"summary": "Fallback model analysis", "evidence_referenced": [alert["rule_id"]]}), None, 200

    monkeypatch.setattr(ai_service, "_call_openrouter", fake_call)
    response = client.post(f"/api/v1/alerts/{alert['id']}/analyze", headers=auth(admin_token))
    body = response.json()
    assert body["status"] == "success"
    assert body["fallback_used"] is True
    assert body["model"] == app.state.settings.openrouter_fallback_model
    assert len(calls) == 2


def test_ai_provider_failure_does_not_break_detection(
    client: TestClient, app, admin_token: str, monkeypatch
) -> None:
    app.state.settings.openrouter_api_key = "test-key"
    agent = _setup(client, admin_token)
    alert = _trigger_alert(client, agent)

    def fake_call(settings, messages, model):
        return None, "provider request timed out", None

    monkeypatch.setattr(ai_service, "_call_openrouter", fake_call)
    response = client.post(f"/api/v1/alerts/{alert['id']}/analyze", headers=auth(admin_token))
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "error"
    assert "timed out" in body["error"]
    assert body["fallback_used"] is True
    # New ingestion still produces deterministic alerts with AI down.
    client.post(
        "/api/v1/agent/events",
        headers=agent["headers"],
        json={"events": [_event("process.started", "process", "process", {"pid": 56, "indicators": ["hidden_window_script"]})]},
    )
    assert len(client.get("/api/v1/alerts", headers=auth(admin_token)).json()) == 2


def test_ai_invalid_json_and_auth_failure_are_recorded(
    client: TestClient, app, admin_token: str, monkeypatch
) -> None:
    app.state.settings.openrouter_api_key = "test-key"
    agent = _setup(client, admin_token)
    alert = _trigger_alert(client, agent)
    calls: list[str] = []

    def fake_call(settings, messages, model):
        calls.append(model)
        return "not json at all", None, 200

    monkeypatch.setattr(ai_service, "_call_openrouter", fake_call)
    body = client.post(f"/api/v1/alerts/{alert['id']}/analyze", headers=auth(admin_token)).json()
    assert body["status"] == "error"
    assert "not valid JSON" in body["error"]
    assert len(calls) == 2

    calls.clear()

    def auth_fail(settings, messages, model):
        calls.append(model)
        return None, "provider rejected credentials (HTTP 401)", 401

    monkeypatch.setattr(ai_service, "_call_openrouter", auth_fail)
    body = client.post(f"/api/v1/alerts/{alert['id']}/analyze", headers=auth(admin_token)).json()
    assert body["status"] == "error"
    assert len(calls) == 1  # auth failure is terminal; no fallback retry


def test_ai_settings_normalization() -> None:
    s = Settings(_env_file=None, openrouter_api_key="  test-key  ")
    assert s.openrouter_key == "test-key"
    assert s.openrouter_enabled is True
    assert s.openrouter_primary_model == "nvidia/nemotron-3.5-super-vl:free"
    assert s.openrouter_fallback_model == "nvidia/nemotron-3.5-lightning:free"
    empty = Settings(_env_file=None, openrouter_api_key="")
    assert empty.openrouter_enabled is False


def test_ai_incident_analysis_persists_on_incident(
    client: TestClient, app, admin_token: str, monkeypatch
) -> None:
    app.state.settings.openrouter_api_key = "test-key"
    agent = _setup(client, admin_token)
    _trigger_alert(client, agent)
    incident = client.get("/api/v1/incidents", headers=auth(admin_token)).json()[0]

    def fake_call(settings, messages, model):
        return json.dumps({"summary": "Incident hypothesis", "assumptions": ["Unverified"]}), None, 200

    monkeypatch.setattr(ai_service, "_call_openrouter", fake_call)
    response = client.post(f"/api/v1/incidents/{incident['id']}/analyze", headers=auth(admin_token))
    assert response.status_code == 200
    assert response.json()["status"] == "success"
    detail = client.get(f"/api/v1/incidents/{incident['id']}", headers=auth(admin_token)).json()
    assert detail["ai_summary"]["summary"] == "Incident hypothesis"
    assert detail["ai_summary"]["advisory"] is True
    # AI summary is included as clearly labelled hypothesis in generated reports.
    report = client.post(f"/api/v1/incidents/{incident['id']}/reports", headers=auth(admin_token), json={}).json()
    assert "AI-Assisted Findings (Advisory Hypothesis)" in report["markdown"]
    assert "Incident hypothesis" in report["markdown"]
    no_ai = client.post(
        f"/api/v1/incidents/{incident['id']}/reports",
        headers=auth(admin_token),
        json={"include_ai": False},
    ).json()
    assert "No AI analysis available" in no_ai["markdown"]


# --- Response engine / policy / approval --------------------------------------


def test_action_types_and_policy_defaults(client: TestClient, admin_token: str, analyst_token: str) -> None:
    types = client.get("/api/v1/response/action-types", headers=auth(analyst_token)).json()
    by_type = {t["action_type"]: t for t in types}
    assert by_type["collect_diagnostics"]["response_level"] == 1
    assert by_type["collect_diagnostics"]["execution_mode"] == "automatic"
    assert by_type["terminate_process"]["response_level"] == 2
    assert by_type["terminate_process"]["execution_mode"] == "approval_required"
    assert by_type["rebuild_system"]["response_level"] == 3
    assert by_type["rebuild_system"]["execution_mode"] == "manual_only"

    policies = client.get("/api/v1/response/policies", headers=auth(analyst_token)).json()
    assert len(policies) == len(types)
    # Analyst cannot update policies; admin can.
    denied = client.patch(
        "/api/v1/response/policies/terminate_process", headers=auth(analyst_token), json={"enabled": False}
    )
    assert denied.status_code == 403
    updated = client.patch(
        "/api/v1/response/policies/terminate_process",
        headers=auth(admin_token),
        json={"approval_ttl_seconds": 900},
    )
    assert updated.status_code == 200
    assert updated.json()["approval_ttl_seconds"] == 900


def test_level1_action_is_auto_approved_and_audited(
    client: TestClient, admin_token: str, analyst_token: str, enrolled_agent: dict
) -> None:
    response = client.post(
        "/api/v1/response/actions",
        headers=auth(analyst_token),
        json={
            "endpoint_id": enrolled_agent["endpoint_id"],
            "action_type": "collect_diagnostics",
            "parameters": {},
            "justification": "Gather host details",
        },
    )
    assert response.status_code == 201, response.text
    body = response.json()
    assert body["status"] == "approved"
    assert body["response_level"] == 1
    assert body["approved_by_id"] is None
    assert body["approval_expires_at"] is None
    # Level 1 needs no approval decision.
    decision = client.post(
        f"/api/v1/response/actions/{body['id']}/decision",
        headers=auth(admin_token),
        json={"decision": "approve"},
    )
    assert decision.status_code == 400


def test_level2_requires_admin_approval_with_ttl_and_validation(
    client: TestClient, admin_token: str, analyst_token: str, viewer_token: str, enrolled_agent: dict
) -> None:
    endpoint_id = enrolled_agent["endpoint_id"]
    # Missing required parameter rejected.
    bad = client.post(
        "/api/v1/response/actions",
        headers=auth(analyst_token),
        json={"endpoint_id": endpoint_id, "action_type": "terminate_process", "parameters": {}},
    )
    assert bad.status_code == 400
    extra_parameter = client.post(
        "/api/v1/response/actions",
        headers=auth(analyst_token),
        json={
            "endpoint_id": endpoint_id,
            "action_type": "terminate_process",
            "parameters": {"pid": 1234, "command": "whoami"},
        },
    )
    assert extra_parameter.status_code == 400
    malformed_ip = client.post(
        "/api/v1/response/actions",
        headers=auth(analyst_token),
        json={
            "endpoint_id": endpoint_id,
            "action_type": "block_network_connection",
            "parameters": {"remote_ip": "not-an-ip"},
        },
    )
    assert malformed_ip.status_code == 400
    # Unknown action type rejected (no arbitrary commands).
    unknown = client.post(
        "/api/v1/response/actions",
        headers=auth(analyst_token),
        json={"endpoint_id": endpoint_id, "action_type": "run_shell", "parameters": {"cmd": "whoami"}},
    )
    assert unknown.status_code == 400
    # Viewer cannot request actions.
    denied = client.post(
        "/api/v1/response/actions",
        headers=auth(viewer_token),
        json={"endpoint_id": endpoint_id, "action_type": "terminate_process", "parameters": {"pid": 1234}},
    )
    assert denied.status_code == 403

    created = client.post(
        "/api/v1/response/actions",
        headers=auth(analyst_token),
        json={
            "endpoint_id": endpoint_id,
            "action_type": "terminate_process",
            "parameters": {"pid": 1234, "process_name": "powershell.exe", "process_create_time": 1700000000},
            "justification": "Suspicious encoded powershell",
        },
    )
    assert created.status_code == 201, created.text
    action = created.json()
    assert action["status"] == "pending_approval"
    assert action["response_level"] == 2
    assert action["approval_expires_at"] is not None

    # Analyst cannot approve (requires response:approve which is admin-only).
    self_approve = client.post(
        f"/api/v1/response/actions/{action['id']}/decision",
        headers=auth(analyst_token),
        json={"decision": "approve", "reason": "self"},
    )
    assert self_approve.status_code == 403

    approved = client.post(
        f"/api/v1/response/actions/{action['id']}/decision",
        headers=auth(admin_token),
        json={"decision": "approve", "reason": "Confirmed malicious"},
    )
    assert approved.status_code == 200, approved.text
    body = approved.json()
    assert body["status"] == "approved"
    assert body["approved_by_id"] is not None
    assert body["approval"]["decision"] == "approved"
    assert body["approval"]["decided_by_email"] == "admin@example.com"
    assert body["approval"]["expires_at"] is not None

    # Second decision rejected.
    again = client.post(
        f"/api/v1/response/actions/{action['id']}/decision",
        headers=auth(admin_token),
        json={"decision": "reject", "reason": "changed mind"},
    )
    assert again.status_code == 409


def test_level2_rejection_and_expiry(
    client: TestClient, app, admin_token: str, analyst_token: str, enrolled_agent: dict
) -> None:
    endpoint_id = enrolled_agent["endpoint_id"]
    action = client.post(
        "/api/v1/response/actions",
        headers=auth(analyst_token),
        json={"endpoint_id": endpoint_id, "action_type": "quarantine_file", "parameters": {"path": "C:\\Temp\\x.exe", "sha256": "a" * 64}},
    ).json()
    rejected = client.post(
        f"/api/v1/response/actions/{action['id']}/decision",
        headers=auth(admin_token),
        json={"decision": "reject", "reason": "False positive"},
    ).json()
    assert rejected["status"] == "rejected"
    assert rejected["failure_reason"] == "False positive"

    second = client.post(
        "/api/v1/response/actions",
        headers=auth(analyst_token),
        json={"endpoint_id": endpoint_id, "action_type": "quarantine_file", "parameters": {"path": "C:\\Temp\\y.exe", "sha256": "b" * 64}},
    ).json()
    # Force expiry by moving the window into the past.
    from sqlalchemy import select

    from tecxe_api.models import ResponseAction

    with app.state.session_factory() as session:
        row = session.scalar(select(ResponseAction).where(ResponseAction.id == uuid.UUID(second["id"])))
        row.approval_expires_at = datetime.now(timezone.utc) - timedelta(seconds=5)
        session.commit()
    fetched = client.get(f"/api/v1/response/actions/{second['id']}", headers=auth(analyst_token)).json()
    assert fetched["status"] == "expired"
    assert fetched["approval"]["decision"] == "expired"
    late = client.post(
        f"/api/v1/response/actions/{second['id']}/decision",
        headers=auth(admin_token),
        json={"decision": "approve", "reason": "too late"},
    )
    assert late.status_code == 403 or late.status_code == 409


def test_level3_is_manual_only_and_disabled_policy_blocks_requests(
    client: TestClient, admin_token: str, analyst_token: str, enrolled_agent: dict
) -> None:
    endpoint_id = enrolled_agent["endpoint_id"]
    manual = client.post(
        "/api/v1/response/actions",
        headers=auth(analyst_token),
        json={"endpoint_id": endpoint_id, "action_type": "rebuild_system", "parameters": {}},
    )
    assert manual.status_code == 201
    assert manual.json()["status"] == "manual_required"
    assert manual.json()["response_level"] == 3
    approve = client.post(
        f"/api/v1/response/actions/{manual.json()['id']}/decision",
        headers=auth(admin_token),
        json={"decision": "approve"},
    )
    assert approve.status_code == 403

    client.patch(
        "/api/v1/response/policies/block_network_connection",
        headers=auth(admin_token),
        json={"enabled": False},
    )
    blocked = client.post(
        "/api/v1/response/actions",
        headers=auth(analyst_token),
        json={"endpoint_id": endpoint_id, "action_type": "block_network_connection", "parameters": {"remote_ip": "203.0.113.5"}},
    )
    assert blocked.status_code == 403
