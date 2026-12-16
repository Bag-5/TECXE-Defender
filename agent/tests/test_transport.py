from __future__ import annotations

import json

import httpx
import pytest

from tecxe_agent.config import AgentConfig
from tecxe_agent.transport import AgentTransport, AuthError, TransportError

ENDPOINT_ID = "11111111-1111-4111-8111-111111111111"
CREDENTIAL = "credential-secret-value"


def make_config(**overrides) -> AgentConfig:
    config = AgentConfig(server_url="https://backend.test", **overrides)
    config.endpoint_id = ENDPOINT_ID
    config.set_credential(CREDENTIAL)
    return config


def make_transport(handler, config: AgentConfig | None = None) -> AgentTransport:
    cfg = config or make_config()
    return AgentTransport(cfg, transport=httpx.MockTransport(handler))


def sample_event(n: int = 1) -> dict:
    return {
        "event_id": f"00000000-0000-4000-8000-{n:012d}",
        "schema_version": "1.0",
        "source": "process",
        "category": "process",
        "event_type": "process.started",
        "occurred_at": "2026-01-01T00:00:00+00:00",
        "payload": {"pid": n},
    }


def test_enroll_success():
    captured = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["url"] = str(request.url)
        captured["method"] = request.method
        captured["body"] = json.loads(request.content)
        captured["auth"] = request.headers.get("Authorization")
        return httpx.Response(
            201,
            json={
                "endpoint_id": ENDPOINT_ID,
                "credential": CREDENTIAL,
                "server_time": "2026-01-01T00:00:00Z",
            },
        )

    transport = make_transport(handler)
    response = transport.enroll(
        token="enroll-token-1234567890",
        hostname="HOST1",
        device_id="device-1",
        os_name="Windows",
        os_version="11",
        architecture="AMD64",
        agent_version="0.1.0",
    )
    assert response["endpoint_id"] == ENDPOINT_ID
    assert response["credential"] == CREDENTIAL
    assert captured["url"] == "https://backend.test/api/v1/agent/enroll"
    assert captured["method"] == "POST"
    assert captured["auth"] is None
    assert captured["body"]["token"] == "enroll-token-1234567890"
    assert captured["body"]["hostname"] == "HOST1"
    assert captured["body"]["device_id"] == "device-1"
    transport.close()


def test_enroll_invalid_token_raises_auth_error():
    transport = make_transport(lambda request: httpx.Response(401, json={"detail": "invalid"}))
    with pytest.raises(AuthError) as exc_info:
        transport.enroll(token="bad-token-0000000000", hostname="h", device_id="d")
    assert exc_info.value.retryable is False
    assert exc_info.value.status_code == 401


def test_enroll_rate_limited_raises_retryable_transport_error():
    transport = make_transport(
        lambda request: httpx.Response(429, headers={"Retry-After": "12"}, json={"detail": "slow"})
    )
    with pytest.raises(TransportError) as exc_info:
        transport.enroll(token="token-1234567890", hostname="h", device_id="d")
    assert exc_info.value.retryable is True
    assert exc_info.value.retry_after == 12.0


def test_heartbeat_posts_auth_header_and_payload():
    captured = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["url"] = str(request.url)
        captured["auth"] = request.headers.get("Authorization")
        captured["body"] = json.loads(request.content)
        return httpx.Response(200, json={"status": "ok", "server_time": "2026-01-01T00:00:00Z"})

    transport = make_transport(handler)
    payload = {
        "agent_version": "0.1.0",
        "uptime_seconds": 12.5,
        "cpu_percent": 1.0,
        "memory_percent": 40.0,
        "disk_percent": 55.0,
        "queue_pending": 0,
        "queue_dropped": 0,
        "collectors": {"processes": "ok"},
    }
    response = transport.heartbeat(payload)
    assert response["status"] == "ok"
    assert captured["url"] == "https://backend.test/api/v1/agent/heartbeat"
    assert captured["auth"] == f"Bearer {ENDPOINT_ID}.{CREDENTIAL}"
    assert captured["body"] == payload


@pytest.mark.parametrize("status", [401, 403])
def test_heartbeat_auth_errors(status):
    transport = make_transport(lambda request: httpx.Response(status, json={"detail": "no"}))
    with pytest.raises(AuthError):
        transport.heartbeat({"agent_version": "0.1.0"})


def test_send_events_parses_results():
    captured = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["auth"] = request.headers.get("Authorization")
        captured["body"] = json.loads(request.content)
        return httpx.Response(
            200,
            json={
                "results": [
                    {"event_id": sample_event(1)["event_id"], "status": "accepted"},
                    {"event_id": sample_event(2)["event_id"], "status": "duplicate"},
                    {"event_id": sample_event(3)["event_id"], "status": "rejected", "reason": "bad"},
                ],
                "accepted": 1,
                "duplicate": 1,
                "rejected": 1,
            },
        )

    transport = make_transport(handler)
    events = [sample_event(1), sample_event(2), sample_event(3)]
    response = transport.send_events(events)
    assert response["accepted"] == 1
    assert response["duplicate"] == 1
    assert response["rejected"] == 1
    assert [r["status"] for r in response["results"]] == ["accepted", "duplicate", "rejected"]
    assert captured["auth"] == f"Bearer {ENDPOINT_ID}.{CREDENTIAL}"
    assert captured["body"]["events"] == events


def test_send_events_401_raises_auth_error():
    transport = make_transport(lambda request: httpx.Response(401, json={"detail": "revoked"}))
    with pytest.raises(AuthError):
        transport.send_events([sample_event(1)])


def test_send_events_429_retry_after_http_date():
    retry_at = "Wed, 21 Oct 2099 07:28:00 GMT"
    transport = make_transport(
        lambda request: httpx.Response(429, headers={"Retry-After": retry_at})
    )
    with pytest.raises(TransportError) as exc_info:
        transport.send_events([sample_event(1)])
    assert exc_info.value.retryable is True
    assert exc_info.value.status_code == 429
    assert exc_info.value.retry_after is not None and exc_info.value.retry_after > 0


def test_send_events_503_retryable():
    transport = make_transport(lambda request: httpx.Response(503, text="unavailable"))
    with pytest.raises(TransportError) as exc_info:
        transport.send_events([sample_event(1)])
    assert exc_info.value.retryable is True
    assert exc_info.value.status_code == 503
    assert exc_info.value.retry_after is None


def test_network_error_is_retryable_transport_error():
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused", request=request)

    transport = make_transport(handler)
    with pytest.raises(TransportError) as exc_info:
        transport.send_events([sample_event(1)])
    assert exc_info.value.retryable is True

    with pytest.raises(TransportError) as exc_info:
        transport.heartbeat({"agent_version": "0.1.0"})
    assert exc_info.value.retryable is True


def test_timeout_is_retryable():
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("too slow", request=request)

    transport = make_transport(handler)
    with pytest.raises(TransportError) as exc_info:
        transport.heartbeat({"agent_version": "0.1.0"})
    assert exc_info.value.retryable is True


def test_send_events_empty_short_circuits():
    def handler(request: httpx.Request) -> httpx.Response:  # pragma: no cover - must not run
        raise AssertionError("no request expected")

    transport = make_transport(handler)
    response = transport.send_events([])
    assert response == {"results": [], "accepted": 0, "duplicate": 0, "rejected": 0}


def test_send_events_batch_limit():
    transport = make_transport(lambda request: httpx.Response(200, json={"results": []}))
    with pytest.raises(ValueError):
        transport.send_events([sample_event(i) for i in range(501)])


def test_unenrolled_transport_raises_auth_error():
    config = AgentConfig(server_url="https://backend.test")
    transport = AgentTransport(config, transport=httpx.MockTransport(lambda r: httpx.Response(200, json={})))
    with pytest.raises(AuthError):
        transport.heartbeat({"agent_version": "0.1.0"})
    with pytest.raises(AuthError):
        transport.send_events([sample_event(1)])


def test_non_retryable_400():
    transport = make_transport(lambda request: httpx.Response(400, json={"detail": "bad"}))
    with pytest.raises(TransportError) as exc_info:
        transport.send_events([sample_event(1)])
    assert exc_info.value.retryable is False
    assert exc_info.value.status_code == 400
