from __future__ import annotations

from fastapi.testclient import TestClient

from tests.conftest import ADMIN_EMAIL, auth, login


def test_admin_can_create_and_list_users(client: TestClient, admin_token: str) -> None:
    response = client.post(
        "/api/v1/users",
        headers=auth(admin_token),
        json={
            "email": "New.User@example.com",
            "full_name": "New User",
            "password": "Long-Enough-Password-123!",
            "role": "analyst",
        },
    )

    assert response.status_code == 201
    body = response.json()
    assert body["email"] == "new.user@example.com"
    assert body["role"] == "analyst"
    assert "password_hash" not in body

    listing = client.get("/api/v1/users", headers=auth(admin_token)).json()
    assert any(user["email"] == "new.user@example.com" for user in listing)

    # Newly created user can authenticate.
    token = login(client, "new.user@example.com", "Long-Enough-Password-123!")["access_token"]
    me = client.get("/api/v1/auth/me", headers=auth(token))
    assert me.status_code == 200
    assert me.json()["role"] == "analyst"


def test_duplicate_email_returns_409(client: TestClient, admin_token: str) -> None:
    response = client.post(
        "/api/v1/users",
        headers=auth(admin_token),
        json={
            "email": ADMIN_EMAIL,
            "full_name": "Dup",
            "password": "Long-Enough-Password-123!",
        },
    )

    assert response.status_code == 409
    assert response.json()["error"]["code"] == "conflict"


def test_short_password_is_rejected(client: TestClient, admin_token: str) -> None:
    response = client.post(
        "/api/v1/users",
        headers=auth(admin_token),
        json={
            "email": "short@example.com",
            "full_name": "Short",
            "password": "too-short",
            "role": "viewer",
        },
    )

    assert response.status_code == 422


def test_admin_cannot_deactivate_or_demote_self(client: TestClient, admin_token: str) -> None:
    me = client.get("/api/v1/auth/me", headers=auth(admin_token)).json()

    deactivate = client.patch(
        f"/api/v1/users/{me['id']}", headers=auth(admin_token), json={"is_active": False}
    )
    demote = client.patch(
        f"/api/v1/users/{me['id']}", headers=auth(admin_token), json={"role": "viewer"}
    )

    assert deactivate.status_code == 400
    assert demote.status_code == 400


def test_admin_can_update_role_status_and_password(client: TestClient, admin_token: str) -> None:
    created = client.post(
        "/api/v1/users",
        headers=auth(admin_token),
        json={
            "email": "target@example.com",
            "full_name": "Target",
            "password": "Initial-Password-123!",
            "role": "viewer",
        },
    ).json()

    updated = client.patch(
        f"/api/v1/users/{created['id']}",
        headers=auth(admin_token),
        json={"role": "analyst", "is_active": False, "password": "Rotated-Password-123!"},
    )
    assert updated.status_code == 200
    assert updated.json()["role"] == "analyst"
    assert updated.json()["is_active"] is False

    # Old password no longer works; account is inactive anyway.
    assert (
        client.post(
            "/api/v1/auth/login",
            json={"email": "target@example.com", "password": "Initial-Password-123!"},
        ).status_code
        == 401
    )

    reactivated = client.patch(
        f"/api/v1/users/{created['id']}",
        headers=auth(admin_token),
        json={"is_active": True},
    )
    assert reactivated.status_code == 200
    assert login(client, "target@example.com", "Rotated-Password-123!")["user"]["role"] == "analyst"


def test_admin_handover_and_self_lockout_guard(client: TestClient, admin_token: str) -> None:
    client.post(
        "/api/v1/users",
        headers=auth(admin_token),
        json={
            "email": "second-admin@example.com",
            "full_name": "Second Admin",
            "password": "Second-Admin-Password-123!",
            "role": "admin",
        },
    )
    second_token = login(client, "second-admin@example.com", "Second-Admin-Password-123!")[
        "access_token"
    ]
    second_id = client.get("/api/v1/auth/me", headers=auth(second_token)).json()["id"]
    first_id = client.get("/api/v1/auth/me", headers=auth(admin_token)).json()["id"]

    # Second admin deactivates the original admin: allowed, one active admin remains.
    response = client.patch(
        f"/api/v1/users/{first_id}", headers=auth(second_token), json={"is_active": False}
    )
    assert response.status_code == 200
    assert response.json()["is_active"] is False

    # Deactivated admin's existing token stops working immediately.
    assert client.get("/api/v1/auth/me", headers=auth(admin_token)).status_code == 401

    # The remaining admin cannot deactivate or demote themselves.
    assert (
        client.patch(
            f"/api/v1/users/{second_id}", headers=auth(second_token), json={"is_active": False}
        ).status_code
        == 400
    )
    assert (
        client.patch(
            f"/api/v1/users/{second_id}", headers=auth(second_token), json={"role": "viewer"}
        ).status_code
        == 400
    )


def test_unknown_user_returns_404(client: TestClient, admin_token: str) -> None:
    import uuid

    response = client.patch(
        f"/api/v1/users/{uuid.uuid4()}",
        headers=auth(admin_token),
        json={"is_active": False},
    )
    assert response.status_code == 404


def test_user_changes_are_audited(client: TestClient, admin_token: str) -> None:
    client.post(
        "/api/v1/users",
        headers=auth(admin_token),
        json={
            "email": "audited@example.com",
            "full_name": "Audited",
            "password": "Audit-Password-12345!",
            "role": "viewer",
        },
    )
    logs = client.get("/api/v1/audit-logs", headers=auth(admin_token)).json()
    assert any(entry["action"] == "user.created" for entry in logs)
