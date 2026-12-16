from __future__ import annotations

from fastapi.testclient import TestClient
from pydantic import BaseModel

from tecxe_api.core.config import Settings
from tecxe_api.core.errors import BadRequestError, NotFoundError
from tecxe_api.main import create_app


class _ValidationPayload(BaseModel):
    token: str
    attempts: int


def _assert_error_envelope(body: dict, *, code: str) -> None:
    assert set(body) == {"error"}
    error = body["error"]
    assert error["code"] == code
    assert isinstance(error["message"], str) and error["message"]
    assert "request_id" in error


def test_unknown_route_returns_not_found_envelope(client: TestClient) -> None:
    response = client.get("/does-not-exist")

    assert response.status_code == 404
    body = response.json()
    _assert_error_envelope(body, code="not_found")
    assert body["error"]["request_id"] == response.headers["X-Request-ID"]


def test_method_not_allowed_returns_envelope(client: TestClient) -> None:
    response = client.post("/health/live")

    assert response.status_code == 405
    _assert_error_envelope(response.json(), code="method_not_allowed")


def test_app_error_subclass_uses_its_status_and_message(client: TestClient) -> None:
    app = client.app
    assert app is not None

    @app.get("/_test/not-found")
    async def raise_not_found() -> None:  # pragma: no cover - never returns
        raise NotFoundError("Endpoint record was not found.")

    @app.get("/_test/bad-request")
    async def raise_bad_request() -> None:  # pragma: no cover - never returns
        raise BadRequestError(details={"field": "name"})

    not_found = client.get("/_test/not-found")
    assert not_found.status_code == 404
    body = not_found.json()
    _assert_error_envelope(body, code="not_found")
    assert body["error"]["message"] == "Endpoint record was not found."

    bad_request = client.get("/_test/bad-request")
    assert bad_request.status_code == 400
    body = bad_request.json()
    _assert_error_envelope(body, code="bad_request")
    assert body["error"]["details"] == {"field": "name"}


def test_validation_error_does_not_echo_submitted_values(settings: Settings) -> None:
    app = create_app(settings)

    @app.post("/_test/validate")
    async def validate(payload: _ValidationPayload) -> dict[str, str]:
        return {"ok": "yes"}

    with TestClient(app) as local_client:
        response = local_client.post(
            "/_test/validate",
            json={"token": "super-secret-value", "attempts": "not-an-int"},
        )

    assert response.status_code == 422
    body = response.json()
    _assert_error_envelope(body, code="validation_error")
    details = body["error"]["details"]
    assert isinstance(details, list) and details
    serialized = response.text
    assert "super-secret-value" not in serialized
    assert "not-an-int" not in serialized
    assert any(item["field"] == "attempts" for item in details)


def test_unhandled_exception_returns_generic_500_without_details(
    settings: Settings,
) -> None:
    app = create_app(settings)

    @app.get("/_test/boom")
    async def boom() -> None:  # pragma: no cover - never returns
        raise RuntimeError("sensitive internal detail")

    with TestClient(app, raise_server_exceptions=False) as local_client:
        response = local_client.get("/_test/boom")

    assert response.status_code == 500
    body = response.json()
    _assert_error_envelope(body, code="internal_error")
    assert body["error"]["message"] == "Internal server error."
    assert "sensitive internal detail" not in response.text
    assert "Traceback" not in response.text


def test_docs_disabled_in_production() -> None:
    production = Settings(
        _env_file=None, app_env="production", app_secret_key="prod-like-secret-with-32-bytes-minimum!"
    )
    app = create_app(production)
    with TestClient(app) as local_client:
        assert local_client.get("/docs").status_code == 404
        assert local_client.get("/openapi.json").status_code == 404
        assert local_client.get("/health/live").status_code == 200
