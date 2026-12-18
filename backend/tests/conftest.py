from __future__ import annotations

from collections.abc import Iterator

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from tecxe_api.core.config import Settings
from tecxe_api.core.security import hash_password
from tecxe_api.db.base import Base
from tecxe_api.main import create_app
from tecxe_api.models import User
import tecxe_api.models  # noqa: F401 - registers models on Base.metadata

ADMIN_EMAIL = "admin@example.com"
ADMIN_PASSWORD = "Sup3r-Secret-Admin-Passw0rd!"
ANALYST_EMAIL = "analyst@example.com"
VIEWER_EMAIL = "viewer@example.com"
USER_PASSWORD = "User-Passw0rd-For-Tests!"


@pytest.fixture()
def settings() -> Settings:
    # _env_file=None keeps tests isolated from any developer .env on disk.
    return Settings(
        _env_file=None,
        app_env="test",
        app_secret_key="test-secret-key-for-unit-tests-only-32bytes!",
        database_url="sqlite://",
        access_token_expire_minutes=30,
        login_rate_limit_attempts=100,
        openrouter_api_key=None,
    )


@pytest.fixture()
def app(settings: Settings) -> Iterator[FastAPI]:
    application = create_app(settings)
    engine = application.state.engine
    Base.metadata.create_all(engine)

    session_factory: sessionmaker[Session] = application.state.session_factory
    with session_factory() as session:
        session.add_all(
            [
                User(
                    email=ADMIN_EMAIL,
                    full_name="Admin User",
                    password_hash=hash_password(ADMIN_PASSWORD),
                    role="admin",
                    is_active=True,
                ),
                User(
                    email=ANALYST_EMAIL,
                    full_name="Analyst User",
                    password_hash=hash_password(USER_PASSWORD),
                    role="analyst",
                    is_active=True,
                ),
                User(
                    email=VIEWER_EMAIL,
                    full_name="Viewer User",
                    password_hash=hash_password(USER_PASSWORD),
                    role="viewer",
                    is_active=True,
                ),
            ]
        )
        session.commit()

    try:
        yield application
    finally:
        Base.metadata.drop_all(engine)
        engine.dispose()


@pytest.fixture()
def client(app: FastAPI) -> Iterator[TestClient]:
    with TestClient(app) as test_client:
        yield test_client
    app.state.login_limiter.reset()


def login(client: TestClient, email: str, password: str) -> dict:
    response = client.post("/api/v1/auth/login", json={"email": email, "password": password})
    assert response.status_code == 200, response.text
    return response.json()


@pytest.fixture()
def admin_token(client: TestClient) -> str:
    return login(client, ADMIN_EMAIL, ADMIN_PASSWORD)["access_token"]


@pytest.fixture()
def analyst_token(client: TestClient) -> str:
    return login(client, ANALYST_EMAIL, USER_PASSWORD)["access_token"]


@pytest.fixture()
def viewer_token(client: TestClient) -> str:
    return login(client, VIEWER_EMAIL, USER_PASSWORD)["access_token"]


def auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture()
def enrolled_agent(client: TestClient, admin_token: str) -> dict:
    """Create an enrollment token and enroll an endpoint; returns identity + headers."""
    token_response = client.post(
        "/api/v1/enrollment-tokens",
        json={"label": "pytest-endpoint"},
        headers=auth(admin_token),
    )
    assert token_response.status_code == 201, token_response.text
    enrollment_token = token_response.json()["token"]

    enroll_response = client.post(
        "/api/v1/agent/enroll",
        json={
            "token": enrollment_token,
            "hostname": "TEST-ENDPOINT-01",
            "device_id": "device-abc-123",
            "os_name": "Windows",
            "os_version": "11",
            "architecture": "AMD64",
            "agent_version": "0.1.0",
        },
    )
    assert enroll_response.status_code == 201, enroll_response.text
    body = enroll_response.json()
    return {
        "endpoint_id": body["endpoint_id"],
        "credential": body["credential"],
        "headers": {"Authorization": f"Bearer {body['endpoint_id']}.{body['credential']}"},
    }
