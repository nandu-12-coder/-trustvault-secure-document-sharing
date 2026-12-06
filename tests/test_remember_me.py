"""Tests for Remember Me and browser password manager attributes on login."""

import re

import pytest

from vault_app import create_nandini_vault_app
from vault_app.extensions import db, limiter


def _extract_csrf_token(html_bytes: bytes) -> str:
    match = re.search(r'name="csrf_token"[^>]*value="([^"]+)"', html_bytes.decode("utf-8"))
    assert match is not None
    return match.group(1)


@pytest.fixture()
def app(tmp_path):
    """Isolated Flask app for Remember Me tests."""
    db_file = tmp_path / "test_remember.db"
    storage_dir = tmp_path / "private_storage"

    flask_app = create_nandini_vault_app(
        config_name="testing",
        config_overrides={
            "SQLALCHEMY_DATABASE_URI": f"sqlite:///{db_file}",
            "TRUSTVAULT_STORAGE_DIR": str(storage_dir),
            "SECRET_KEY": "remember-me-test-secret-key",
            "MAX_FAILED_LOGIN_ATTEMPTS": 3,
        },
    )
    with flask_app.app_context():
        db.create_all()

    yield flask_app

    with flask_app.app_context():
        limiter.reset()
        db.session.remove()
        db.drop_all()


@pytest.fixture()
def client(app):
    return app.test_client()


def _register(client, email: str = "rem@example.com", password: str = "Vault@Strong2026!"):
    reg = client.get("/register")
    resp = client.post(
        "/register",
        data={
            "csrf_token": _extract_csrf_token(reg.data),
            "full_name": "Gunji Nandini",
            "email": email,
            "password": password,
            "confirm_password": password,
        },
        follow_redirects=False,
    )
    assert resp.status_code == 302


def test_login_form_exposes_remember_me_and_password_manager_attributes(client):
    """Login HTML provides standard autocomplete hints, Remember Me checkbox, and no storage leaks."""
    resp = client.get("/login")
    assert resp.status_code == 200
    html = resp.data.decode("utf-8")

    assert 'autocomplete="on"' in html
    assert 'autocomplete="username"' in html
    assert 'autocomplete="current-password"' in html
    assert 'name="remember_me"' in html
    assert "Remember Me" in html
    assert "localStorage" not in html
    assert "sessionStorage" not in html


def test_login_with_remember_me_checked_sets_hardened_cookie_and_logout_clears_it(client):
    """Remember Me sets HttpOnly SameSite remember_token without plaintext password and clears on logout."""
    secret_pw = "Vault@Strong2026!"
    _register(client, email="rem_on@example.com", password=secret_pw)

    login_page = client.get("/login")
    login_resp = client.post(
        "/login",
        data={
            "csrf_token": _extract_csrf_token(login_page.data),
            "email": "rem_on@example.com",
            "password": secret_pw,
            "remember_me": "y",
        },
        follow_redirects=False,
    )
    assert login_resp.status_code == 302
    assert "/dashboard" in login_resp.headers["Location"]

    cookies = login_resp.headers.getlist("Set-Cookie")
    remember_cookies = [c for c in cookies if c.startswith("remember_token=")]
    assert len(remember_cookies) == 1
    assert "HttpOnly" in remember_cookies[0]
    assert "SameSite=Lax" in remember_cookies[0]
    assert secret_pw not in remember_cookies[0]

    # Deleting the transient session cookie still keeps remember_token active until logout
    client.delete_cookie("session")
    assert client.get("/dashboard").status_code == 200

    # CSRF-protected POST /logout must revoke both session and remember_token
    dash = client.get("/dashboard")
    logout_resp = client.post(
        "/logout",
        data={"csrf_token": _extract_csrf_token(dash.data)},
        follow_redirects=False,
    )
    assert logout_resp.status_code == 302
    assert client.get("/dashboard", follow_redirects=False).status_code == 302


def test_login_with_remember_me_unchecked_issues_no_remember_cookie(client):
    """Unchecked Remember Me does not issue a persistent remember_token cookie."""
    _register(client, email="rem_off@example.com")

    login_page = client.get("/login")
    login_resp = client.post(
        "/login",
        data={
            "csrf_token": _extract_csrf_token(login_page.data),
            "email": "rem_off@example.com",
            "password": "Vault@Strong2026!",
        },
        follow_redirects=False,
    )
    assert login_resp.status_code == 302
    cookies = login_resp.headers.getlist("Set-Cookie")
    assert not any(c.startswith("remember_token=") for c in cookies)


def test_wrong_password_and_missing_csrf_rejected_even_with_remember_me(client):
    """Incorrect passwords, lockout, and CSRF enforcement are unaffected by Remember Me."""
    _register(client, email="rem_sec@example.com")

    no_csrf = client.post(
        "/login",
        data={
            "email": "rem_sec@example.com",
            "password": "Vault@Strong2026!",
            "remember_me": "y",
        },
    )
    assert no_csrf.status_code == 400

    for _ in range(3):
        login_page = client.get("/login")
        bad = client.post(
            "/login",
            data={
                "csrf_token": _extract_csrf_token(login_page.data),
                "email": "rem_sec@example.com",
                "password": "WrongPassword!99",
                "remember_me": "y",
            },
        )
        assert bad.status_code == 200
        assert not any(
            c.startswith("remember_token=") and not c.startswith("remember_token=;")
            for c in bad.headers.getlist("Set-Cookie")
        )

    # Account is now locked even with correct password + remember_me
    login_page = client.get("/login")
    locked = client.post(
        "/login",
        data={
            "csrf_token": _extract_csrf_token(login_page.data),
            "email": "rem_sec@example.com",
            "password": "Vault@Strong2026!",
            "remember_me": "y",
        },
    )
    assert locked.status_code == 200
    assert b"temporarily locked" in locked.data
