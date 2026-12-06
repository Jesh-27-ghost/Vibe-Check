"""Tests for session-scoped authentication endpoints and multi-view UI serving."""

from fastapi.testclient import TestClient

from backend.app.main import app


client = TestClient(app)


def test_landing_auth_workbench_ui_served():
    res = client.get("/")
    assert res.status_code == 200
    html = res.text
    assert 'id="view-landing"' in html
    assert 'id="view-auth"' in html
    assert 'id="view-workbench"' in html
    assert "Vibe se code banao," in html
    assert "check karke ship karo." in html
    assert "Intake, Rescan & Diff Verification Engine" in html


def test_auth_register_login_guest_logout_flow():
    # Register new account
    reg = client.post(
        "/api/v1/auth/register",
        json={"name": "Aarav", "email": "aarav.test@example.com", "password": "strong-password-123"},
    )
    assert reg.status_code == 200, reg.text
    reg_data = reg.json()
    assert reg_data["token"]
    assert reg_data["user"]["email"] == "aarav.test@example.com"
    assert reg_data["user"]["mode"] == "account"
    assert "pw_hash" not in reg_data["user"]

    # Duplicate register rejected
    dup = client.post(
        "/api/v1/auth/register",
        json={"name": "Aarav", "email": "aarav.test@example.com", "password": "strong-password-123"},
    )
    assert dup.status_code == 409

    # Wrong password rejected
    bad_login = client.post(
        "/api/v1/auth/login",
        json={"email": "aarav.test@example.com", "password": "wrong-password"},
    )
    assert bad_login.status_code == 401

    # Valid login succeeds
    good_login = client.post(
        "/api/v1/auth/login",
        json={"email": "aarav.test@example.com", "password": "strong-password-123"},
    )
    assert good_login.status_code == 200
    token = good_login.json()["token"]
    assert token

    # Guest workspace succeeds
    guest = client.post("/api/v1/auth/guest")
    assert guest.status_code == 200
    assert guest.json()["user"]["mode"] == "guest"

    # Logout clears session
    logout = client.post("/api/v1/auth/logout", headers={"Authorization": f"Bearer {token}"})
    assert logout.status_code == 200
    assert logout.json()["status"] == "logged_out"
