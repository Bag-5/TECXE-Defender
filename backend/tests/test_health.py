from __future__ import annotations

from fastapi.testclient import TestClient

from tecxe_api import __version__


def test_liveness_returns_ok(client: TestClient) -> None:
    response = client.get("/health/live")

    assert response.status_code == 200
    assert response.json() == {
        "status": "ok",
        "service": "TECXE-Defender",
        "version": __version__,
    }


def test_readiness_reports_database_ok_when_configured(client: TestClient) -> None:
    response = client.get("/health/ready")

    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ready"
    assert body["service"] == "TECXE-Defender"
    assert body["version"] == __version__
    assert body["checks"] == [{"name": "database", "status": "ok", "detail": None}]


def test_readiness_degrades_without_database(settings) -> None:
    from fastapi.testclient import TestClient as TC

    from tecxe_api.core.config import Settings
    from tecxe_api.main import create_app

    no_db = Settings(
        _env_file=None,
        app_env="test",
        app_secret_key="test-secret-key-for-unit-tests-only-32bytes!",
        database_url=None,
    )
    app = create_app(no_db)
    with TC(app) as local_client:
        response = local_client.get("/health/ready")

    assert response.status_code == 200
    body = response.json()
    assert body["checks"] == [
        {
            "name": "database",
            "status": "not_configured",
            "detail": "DATABASE_URL is not configured.",
        }
    ]


def test_request_id_is_generated_and_returned(client: TestClient) -> None:
    response = client.get("/health/live")

    request_id = response.headers.get("X-Request-ID")
    assert request_id is not None
    assert len(request_id) == 32


def test_valid_inbound_request_id_is_preserved(client: TestClient) -> None:
    response = client.get("/health/live", headers={"X-Request-ID": "trace-abc-12345"})

    assert response.headers["X-Request-ID"] == "trace-abc-12345"


def test_invalid_inbound_request_id_is_replaced(client: TestClient) -> None:
    for bad_id in ("short", "bad id with spaces", "x" * 65, "abc<script>"):
        response = client.get("/health/live", headers={"X-Request-ID": bad_id})
        request_id = response.headers["X-Request-ID"]
        assert request_id != bad_id
        assert len(request_id) == 32


def test_request_ids_are_unique_per_request(client: TestClient) -> None:
    first = client.get("/health/live").headers["X-Request-ID"]
    second = client.get("/health/live").headers["X-Request-ID"]

    assert first != second
