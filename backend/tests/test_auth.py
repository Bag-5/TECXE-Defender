from __future__ import annotations

import uuid

from fastapi.testclient import TestClient

from tecxe_api.core.rate_limit import SlidingWindowLimiter
from tecxe_api.core.security import (
    create_access_token,
    decode_access_token,
    hash_password,
    verify_password,
)
from tecxe_api.models import User
from tests.conftest import ADMIN_EMAIL, ADMIN_PASSWORD, USER_PASSWORD, VIEWER_EMAIL, auth, login


def test_password_hash_roundtrip() -> None:
    encoded = hash_password("correct horse battery staple")

    assert encoded.startswith("pbkdf2_sha256$600000$")
    assert verify_password("correct horse battery staple", encoded)
    assert not verify_password("wrong password", encoded)
    assert not verify_password("anything", "not-a-valid-hash")
    assert encoded != hash_password("correct horse battery staple")  # random salt


def test_login_success_returns_token_and_user(client: TestClient) -> None:
    response = client.post(
        "/api/v1/auth/login", json={"email": ADMIN_EMAIL, "password": ADMIN_PASSWORD}
    )

    assert response.status_code == 200
    body = response.json()
    assert body["token_type"] == "bearer"
    assert body["expires_in"] == 1800
    assert body["user"]["email"] == ADMIN_EMAIL
    assert body["user"]["role"] == "admin"
    assert "password_hash" not in body["user"]
    assert "access_token" in body and body["access_token"].count(".") == 2


def test_login_email_is_case_insensitive(client: TestClient) -> None:
    response = client.post(
        "/api/v1/auth/login",
        json={"email": ADMIN_EMAIL.upper(), "password": ADMIN_PASSWORD},
    )

    assert response.status_code == 200


def test_login_wrong_password_is_generic_401(client: TestClient) -> None:
    response = client.post(
        "/api/v1/auth/login", json={"email": ADMIN_EMAIL, "password": "definitely-wrong"}
    )

    assert response.status_code == 401
    assert response.json()["error"]["message"] == "Invalid email or password."


def test_login_unknown_email_matches_wrong_password_response(client: TestClient) -> None:
    unknown = client.post(
        "/api/v1/auth/login", json={"email": "nobody@example.com", "password": "whatever-pass"}
    )
    wrong = client.post(
        "/api/v1/auth/login", json={"email": ADMIN_EMAIL, "password": "whatever-pass"}
    )

    assert unknown.status_code == wrong.status_code == 401
    assert unknown.json()["error"]["message"] == wrong.json()["error"]["message"]


def test_inactive_user_cannot_login_or_use_token(app, client: TestClient) -> None:
    factory = app.state.session_factory
    with factory() as session:
        user = session.query(User).filter_by(email=VIEWER_EMAIL).one()
        user.is_active = False
        session.commit()
        token, _ = create_access_token(
            app.state.settings, user_id=str(user.id), role=user.role
        )

    login_response = client.post(
        "/api/v1/auth/login", json={"email": VIEWER_EMAIL, "password": USER_PASSWORD}
    )
    assert login_response.status_code == 401

    me_response = client.get("/api/v1/auth/me", headers=auth(token))
    assert me_response.status_code == 401


def test_me_requires_token_and_returns_identity(client: TestClient, analyst_token: str) -> None:
    assert client.get("/api/v1/auth/me").status_code == 401
    assert client.get("/api/v1/auth/me", headers=auth("garbage")).status_code == 401

    response = client.get("/api/v1/auth/me", headers=auth(analyst_token))
    assert response.status_code == 200
    assert response.json()["email"] == "analyst@example.com"
    assert response.json()["role"] == "analyst"


def test_expired_token_is_rejected(app, client: TestClient) -> None:
    with app.state.session_factory() as session:
        user = session.query(User).filter_by(email=ADMIN_EMAIL).one()
        token, _ = create_access_token(
            app.state.settings, user_id=str(user.id), role="admin", expires_minutes=-1
        )

    response = client.get("/api/v1/auth/me", headers=auth(token))
    assert response.status_code == 401


def test_token_signed_with_wrong_key_is_rejected(app, client: TestClient, monkeypatch) -> None:
    real = app.state.settings
    forged_settings = real.model_copy(
        update={"app_secret_key": type(real.app_secret_key)("attacker-key-long-enough-for-hs256-32b")}
    )
    token, _ = create_access_token(forged_settings, user_id=str(uuid.uuid4()), role="admin")

    assert decode_access_token(real, token) is None
    assert client.get("/api/v1/auth/me", headers=auth(token)).status_code == 401


def test_login_rate_limit_returns_429(client: TestClient, app) -> None:
    app.state.login_limiter = SlidingWindowLimiter(2, 60)
    payload = {"email": ADMIN_EMAIL, "password": "wrong"}
    assert client.post("/api/v1/auth/login", json=payload).status_code == 401
    assert client.post("/api/v1/auth/login", json=payload).status_code == 401

    limited = client.post("/api/v1/auth/login", json=payload)
    assert limited.status_code == 429
    assert limited.json()["error"]["code"] == "rate_limited"


def test_successful_login_updates_last_login_and_audits(client: TestClient, admin_token: str) -> None:
    client.post(
        "/api/v1/auth/login", json={"email": ADMIN_EMAIL, "password": "definitely-wrong"}
    )
    login(client, ADMIN_EMAIL, ADMIN_PASSWORD)

    logs = client.get("/api/v1/audit-logs", headers=auth(admin_token)).json()
    actions = [entry["action"] for entry in logs]
    assert "auth.login_succeeded" in actions
    assert "auth.login_failed" in actions
    failed = next(entry for entry in logs if entry["action"] == "auth.login_failed")
    assert "password" not in str(failed).lower() or "definitely-wrong" not in str(failed)


def test_rbac_matrix(client: TestClient, admin_token: str, analyst_token: str, viewer_token: str) -> None:
    # Viewer/analyst cannot reach admin-only resources.
    for token in (analyst_token, viewer_token):
        assert client.get("/api/v1/users", headers=auth(token)).status_code == 403
        assert client.get("/api/v1/enrollment-tokens", headers=auth(token)).status_code == 403
        assert client.get("/api/v1/audit-logs", headers=auth(token)).status_code == 403
        assert client.post("/api/v1/users", json={}, headers=auth(token)).status_code == 403

    # Authenticated non-admins can read operational data.
    for token in (analyst_token, viewer_token):
        assert client.get("/api/v1/endpoints", headers=auth(token)).status_code == 200
        assert client.get("/api/v1/overview", headers=auth(token)).status_code == 200

    # Admin can do everything.
    assert client.get("/api/v1/users", headers=auth(admin_token)).status_code == 200
    assert client.get("/api/v1/enrollment-tokens", headers=auth(admin_token)).status_code == 200


def test_unauthenticated_requests_are_rejected(client: TestClient) -> None:
    for path in (
        "/api/v1/auth/me",
        "/api/v1/users",
        "/api/v1/endpoints",
        "/api/v1/events",
        "/api/v1/overview",
        "/api/v1/audit-logs",
        "/api/v1/enrollment-tokens",
    ):
        response = client.get(path)
        assert response.status_code == 401, path
