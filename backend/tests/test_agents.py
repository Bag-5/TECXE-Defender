from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient

from tests.conftest import auth


def _event(event_type: str = "process.started", **overrides) -> dict:
    base = {
        "event_id": str(uuid.uuid4()),
        "schema_version": "1.0",
        "source": "process",
        "category": "process",
        "event_type": event_type,
        "occurred_at": datetime.now(timezone.utc).isoformat(),
        "payload": {"pid": 1234, "name": "notepad.exe"},
    }
    base.update(overrides)
    return base


# --- Enrollment -------------------------------------------------------------


def test_create_enrollment_token_requires_admin(client: TestClient, analyst_token: str) -> None:
    assert (
        client.post(
            "/api/v1/enrollment-tokens", json={"label": "x"}, headers=auth(analyst_token)
        ).status_code
        == 403
    )


def test_enrollment_token_is_returned_once_and_hash_not_exposed(
    client: TestClient, admin_token: str
) -> None:
    created = client.post(
        "/api/v1/enrollment-tokens",
        json={"label": "laptop", "ttl_seconds": 300},
        headers=auth(admin_token),
    )
    assert created.status_code == 201
    body = created.json()
    assert len(body["token"]) >= 32

    listing = client.get("/api/v1/enrollment-tokens", headers=auth(admin_token)).json()
    assert all("token" not in item and "token_hash" not in item for item in listing)

    logs = client.get("/api/v1/audit-logs", headers=auth(admin_token)).json()
    assert not any(body["token"] in str(entry) for entry in logs)


def _new_token(client: TestClient, admin_token: str, ttl: int | None = None) -> str:
    payload = {"label": "test"}
    if ttl is not None:
        payload["ttl_seconds"] = ttl
    response = client.post("/api/v1/enrollment-tokens", json=payload, headers=auth(admin_token))
    assert response.status_code == 201
    return response.json()["token"]


def test_enroll_success_and_token_single_use(client: TestClient, admin_token: str) -> None:
    token = _new_token(client, admin_token)
    enroll_payload = {
        "token": token,
        "hostname": "WIN-01",
        "device_id": "machine-guid-1",
        "os_name": "Windows",
        "os_version": "11",
        "architecture": "AMD64",
        "agent_version": "0.1.0",
    }
    first = client.post("/api/v1/agent/enroll", json=enroll_payload)
    assert first.status_code == 201
    body = first.json()
    assert uuid.UUID(body["endpoint_id"])
    assert len(body["credential"]) >= 32

    reuse = client.post("/api/v1/agent/enroll", json=enroll_payload)
    assert reuse.status_code == 401
    assert reuse.json()["error"]["code"] == "unauthorized"


def test_enroll_rejects_invalid_revoked_and_expired_tokens(
    app, client: TestClient, admin_token: str
) -> None:
    base = {
        "hostname": "WIN-01",
        "device_id": "machine-guid-1",
        "os_name": "Windows",
        "os_version": "11",
        "architecture": "AMD64",
        "agent_version": "0.1.0",
    }
    invalid = client.post("/api/v1/agent/enroll", json={**base, "token": "x" * 40})
    assert invalid.status_code == 401

    # Revoked token.
    created = client.post(
        "/api/v1/enrollment-tokens", json={"label": "revoke-me"}, headers=auth(admin_token)
    ).json()
    revoke = client.delete(
        f"/api/v1/enrollment-tokens/{created['id']}", headers=auth(admin_token)
    )
    assert revoke.status_code == 200
    assert revoke.json()["revoked_at"] is not None
    assert client.post(
        "/api/v1/agent/enroll", json={**base, "token": created["token"]}
    ).status_code == 401

    # Expired token (expire it directly in the database).
    expired = client.post(
        "/api/v1/enrollment-tokens", json={"label": "expired"}, headers=auth(admin_token)
    ).json()
    from tecxe_api.models import EnrollmentToken

    with app.state.session_factory() as session:
        row = session.get(EnrollmentToken, uuid.UUID(expired["id"]))
        row.expires_at = datetime.now(timezone.utc) - timedelta(seconds=5)
        session.commit()
    result = client.post("/api/v1/agent/enroll", json={**base, "token": expired["token"]})
    assert result.status_code == 401


def test_enrollment_is_audited(client: TestClient, admin_token: str, enrolled_agent: dict) -> None:
    logs = client.get("/api/v1/audit-logs", headers=auth(admin_token)).json()
    assert any(entry["action"] == "endpoint.enrolled" for entry in logs)


# --- Agent authentication ---------------------------------------------------


def test_agent_endpoints_require_valid_credential(client: TestClient, enrolled_agent: dict) -> None:
    endpoint_id = enrolled_agent["endpoint_id"]
    credential = enrolled_agent["credential"]

    bad_headers = [
        {},
        {"Authorization": "Bearer garbage"},
        {"Authorization": f"Bearer {endpoint_id}.wrong-secret"},
        {"Authorization": f"Bearer {uuid.uuid4()}.{credential}"},
        {"Authorization": f"Basic {endpoint_id}.{credential}"},
    ]
    for headers in bad_headers:
        response = client.post(
            "/api/v1/agent/heartbeat", json={"agent_version": "0.1.0"}, headers=headers
        )
        assert response.status_code == 401, headers


def test_heartbeat_updates_endpoint_and_records_health(
    client: TestClient, admin_token: str, enrolled_agent: dict
) -> None:
    response = client.post(
        "/api/v1/agent/heartbeat",
        headers=enrolled_agent["headers"],
        json={
            "agent_version": "0.1.1",
            "uptime_seconds": 42.5,
            "cpu_percent": 12.5,
            "memory_percent": 55.0,
            "disk_percent": 70.0,
            "queue_pending": 3,
            "queue_dropped": 0,
            "collectors": {"process": "ok", "user_system": "degraded"},
        },
    )
    assert response.status_code == 200
    assert response.json()["status"] == "ok"

    endpoint = client.get(
        f"/api/v1/endpoints/{enrolled_agent['endpoint_id']}", headers=auth(admin_token)
    ).json()
    assert endpoint["status"] == "online"
    assert endpoint["agent_version"] == "0.1.1"
    assert endpoint["last_seen_at"] is not None
    health = endpoint["latest_health"]
    assert health["cpu_percent"] == 12.5
    assert health["queue_pending"] == 3
    assert health["collectors"] == {"process": "ok", "user_system": "degraded"}


def test_revoked_endpoint_credential_stops_working(
    client: TestClient, admin_token: str, enrolled_agent: dict
) -> None:
    endpoint_id = enrolled_agent["endpoint_id"]
    revoke = client.post(f"/api/v1/endpoints/{endpoint_id}/revoke", headers=auth(admin_token))
    assert revoke.status_code == 200
    assert revoke.json()["status"] == "revoked"

    assert (
        client.post(
            "/api/v1/agent/heartbeat",
            headers=enrolled_agent["headers"],
            json={"agent_version": "0.1.0"},
        ).status_code
        == 401
    )
    assert (
        client.post(
            "/api/v1/agent/events",
            headers=enrolled_agent["headers"],
            json={"events": [_event()]},
        ).status_code
        == 401
    )

    logs = client.get("/api/v1/audit-logs", headers=auth(admin_token)).json()
    assert any(entry["action"] == "endpoint.revoked" for entry in logs)


def test_non_admin_cannot_revoke_endpoint(
    client: TestClient, analyst_token: str, enrolled_agent: dict
) -> None:
    response = client.post(
        f"/api/v1/endpoints/{enrolled_agent['endpoint_id']}/revoke",
        headers=auth(analyst_token),
    )
    assert response.status_code == 403


# --- Event ingestion --------------------------------------------------------


def test_event_batch_ingest_and_ack_results(
    client: TestClient, admin_token: str, enrolled_agent: dict
) -> None:
    first = _event()
    second = _event("network.connection_opened", source="network", category="network")
    response = client.post(
        "/api/v1/agent/events",
        headers=enrolled_agent["headers"],
        json={"events": [first, second]},
    )

    assert response.status_code == 200
    body = response.json()
    assert body["accepted"] == 2
    assert body["duplicate"] == 0
    assert body["rejected"] == 0
    assert {item["status"] for item in body["results"]} == {"accepted"}

    events = client.get(
        f"/api/v1/endpoints/{enrolled_agent['endpoint_id']}/events",
        headers=auth(admin_token),
    ).json()
    assert {event["event_id"] for event in events} == {first["event_id"], second["event_id"]}
    assert all(event["schema_version"] == "1.0" for event in events)


def test_duplicate_events_are_deduplicated(
    client: TestClient, admin_token: str, enrolled_agent: dict
) -> None:
    event = _event()
    first = client.post(
        "/api/v1/agent/events", headers=enrolled_agent["headers"], json={"events": [event]}
    ).json()
    assert first["accepted"] == 1

    # Resend the same event (simulates lost acknowledgement / retry after restart).
    second = client.post(
        "/api/v1/agent/events", headers=enrolled_agent["headers"], json={"events": [event]}
    ).json()
    assert second["accepted"] == 0
    assert second["duplicate"] == 1
    assert second["results"][0]["status"] == "duplicate"

    # Duplicate inside the same batch.
    fresh = _event()
    third = client.post(
        "/api/v1/agent/events",
        headers=enrolled_agent["headers"],
        json={"events": [fresh, dict(fresh)]},
    ).json()
    assert third["accepted"] == 1
    assert third["duplicate"] == 1

    events = client.get(
        f"/api/v1/endpoints/{enrolled_agent['endpoint_id']}/events",
        headers=auth(admin_token),
    ).json()
    assert len(events) == 2


def test_invalid_events_are_rejected_without_failing_batch(
    client: TestClient, admin_token: str, enrolled_agent: dict
) -> None:
    good = _event()
    bad_uuid = _event(event_id="not-a-uuid")
    bad_timezone = _event(
        occurred_at=datetime.now(timezone.utc).replace(tzinfo=None).isoformat()
    )
    bad_category = _event(source="unknown", category="unknown")
    oversized = _event(payload={"blob": "x" * 20_000})

    response = client.post(
        "/api/v1/agent/events",
        headers=enrolled_agent["headers"],
        json={"events": [good, bad_uuid, bad_timezone, bad_category, oversized]},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["accepted"] == 1
    assert body["rejected"] == 4
    rejected = [item for item in body["results"] if item["status"] == "rejected"]
    assert all(item["reason"] for item in rejected)
    assert "x" * 100 not in response.text


def test_endpoint_identity_comes_only_from_credential(
    client: TestClient, admin_token: str, enrolled_agent: dict
) -> None:
    other = client.post(
        "/api/v1/enrollment-tokens", json={"label": "other"}, headers=auth(admin_token)
    ).json()["token"]
    other_enroll = client.post(
        "/api/v1/agent/enroll",
        json={
            "token": other,
            "hostname": "WIN-02",
            "device_id": "machine-guid-2",
            "os_name": "Windows",
            "os_version": "11",
            "architecture": "AMD64",
            "agent_version": "0.1.0",
        },
    ).json()

    # Agent A tries to attribute the event to endpoint B via body fields.
    event = _event(endpoint_id=other_enroll["endpoint_id"])
    response = client.post(
        "/api/v1/agent/events", headers=enrolled_agent["headers"], json={"events": [event]}
    )
    assert response.json()["accepted"] == 1

    stored_for_a = client.get(
        f"/api/v1/endpoints/{enrolled_agent['endpoint_id']}/events",
        headers=auth(admin_token),
    ).json()
    stored_for_b = client.get(
        f"/api/v1/endpoints/{other_enroll['endpoint_id']}/events",
        headers=auth(admin_token),
    ).json()
    assert len(stored_for_a) == 1
    assert len(stored_for_b) == 0


def test_batch_limits_enforced(client: TestClient, enrolled_agent: dict) -> None:
    too_many = [_event() for _ in range(501)]
    assert (
        client.post(
            "/api/v1/agent/events",
            headers=enrolled_agent["headers"],
            json={"events": too_many},
        ).status_code
        == 422
    )
    assert (
        client.post(
            "/api/v1/agent/events", headers=enrolled_agent["headers"], json={"events": []}
        ).status_code
        == 422
    )


def test_agent_event_rate_limit(client: TestClient, app, enrolled_agent: dict) -> None:
    from tecxe_api.core.rate_limit import SlidingWindowLimiter

    app.state.agent_event_limiter = SlidingWindowLimiter(2, 60)
    for _ in range(2):
        assert (
            client.post(
                "/api/v1/agent/events",
                headers=enrolled_agent["headers"],
                json={"events": [_event()]},
            ).status_code
            == 200
        )
    limited = client.post(
        "/api/v1/agent/events", headers=enrolled_agent["headers"], json={"events": [_event()]}
    )
    assert limited.status_code == 429


# --- Dashboard reads --------------------------------------------------------


def test_dashboard_endpoints_events_and_overview(
    client: TestClient, admin_token: str, analyst_token: str, enrolled_agent: dict
) -> None:
    client.post(
        "/api/v1/agent/heartbeat",
        headers=enrolled_agent["headers"],
        json={"agent_version": "0.1.0", "cpu_percent": 5.0},
    )
    client.post(
        "/api/v1/agent/events",
        headers=enrolled_agent["headers"],
        json={
            "events": [
                _event(),
                _event("file.created", source="file", category="file"),
                _event("network.port_listening", source="network", category="network"),
            ]
        },
    )

    endpoints = client.get("/api/v1/endpoints", headers=auth(analyst_token)).json()
    assert len(endpoints) == 1
    assert endpoints[0]["status"] == "online"
    assert endpoints[0]["latest_health"]["cpu_percent"] == 5.0

    overview = client.get("/api/v1/overview", headers=auth(analyst_token)).json()
    assert overview["endpoints_total"] == 1
    assert overview["endpoints_online"] == 1
    assert overview["endpoints_offline"] == 0
    assert overview["events_total"] == 3
    assert overview["events_last_24h"] == 3
    assert overview["events_by_category_last_24h"] == {"process": 1, "file": 1, "network": 1}
    assert len(overview["recent_events"]) == 3

    filtered = client.get("/api/v1/events?category=file", headers=auth(analyst_token)).json()
    assert len(filtered) == 1
    assert filtered[0]["event_type"] == "file.created"

    by_type = client.get(
        "/api/v1/events?event_type=network.port_listening", headers=auth(analyst_token)
    ).json()
    assert len(by_type) == 1
    assert by_type[0]["category"] == "network"


def test_offline_status_when_heartbeat_stale(
    app, client: TestClient, admin_token: str, enrolled_agent: dict
) -> None:
    client.post(
        "/api/v1/agent/heartbeat",
        headers=enrolled_agent["headers"],
        json={"agent_version": "0.1.0"},
    )
    from tecxe_api.models import Endpoint

    with app.state.session_factory() as session:
        endpoint = session.get(Endpoint, uuid.UUID(enrolled_agent["endpoint_id"]))
        endpoint.last_seen_at = datetime.now(timezone.utc) - timedelta(seconds=600)
        session.commit()

    detail = client.get(
        f"/api/v1/endpoints/{enrolled_agent['endpoint_id']}", headers=auth(admin_token)
    ).json()
    assert detail["status"] == "offline"

    overview = client.get("/api/v1/overview", headers=auth(admin_token)).json()
    assert overview["endpoints_online"] == 0
    assert overview["endpoints_offline"] == 1


def test_unknown_endpoint_and_event_filters_empty(client: TestClient, analyst_token: str) -> None:
    missing = uuid.uuid4()
    assert (
        client.get(f"/api/v1/endpoints/{missing}", headers=auth(analyst_token)).status_code == 404
    )
    assert (
        client.get(
            f"/api/v1/endpoints/{missing}/events", headers=auth(analyst_token)
        ).status_code
        == 404
    )
    assert client.get("/api/v1/events", headers=auth(analyst_token)).json() == []
