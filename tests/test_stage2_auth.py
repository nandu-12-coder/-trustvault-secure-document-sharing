"""Stage 2 security tests: registration, Argon2id, sessions, CSRF, lockout, and rate limits."""

import re

import pytest

from vault_app import create_nandini_vault_app
from vault_app.extensions import db, limiter
from vault_app.models import NandiniUser


def _extract_csrf_token(html_bytes: bytes) -> str:
    """Extract the hidden CSRF token value rendered inside a Flask-WTF HTML form."""
    html = html_bytes.decode("utf-8")
    match = re.search(r'name="csrf_token"[^>]*value="([^"]+)"', html)
    assert match is not None, "Expected csrf_token hidden input in HTML form."
    return match.group(1)


@pytest.fixture()
def app(tmp_path):
    """Provide an isolated Flask app per test without keeping an outer AppContext open."""
    db_file = tmp_path / "test_stage2.db"
    storage_dir = tmp_path / "private_storage"

    flask_app = create_nandini_vault_app(
        config_name="testing",
        config_overrides={
            "SQLALCHEMY_DATABASE_URI": f"sqlite:///{db_file}",
            "TRUSTVAULT_STORAGE_DIR": str(storage_dir),
            "SECRET_KEY": "stage2-test-secret-key-not-for-prod",
            "MAX_FAILED_LOGIN_ATTEMPTS": 3,
            "ACCOUNT_LOCKOUT_MINUTES": 15,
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
    """Provide a clean Flask test client whose per-request g/session contexts are isolated."""
    return app.test_client()


def _register_user(client, full_name: str, email: str, password: str, extra_fields: dict | None = None):
    get_resp = client.get("/register")
    assert get_resp.status_code == 200
    token = _extract_csrf_token(get_resp.data)
    payload = {
        "csrf_token": token,
        "full_name": full_name,
        "email": email,
        "password": password,
        "confirm_password": password,
    }
    if extra_fields:
        payload.update(extra_fields)
    return client.post("/register", data=payload, follow_redirects=False)


def _login_user(client, email: str, password: str, query_string: str = "", remote_addr: str = "127.0.0.1"):
    get_resp = client.get("/login")
    assert get_resp.status_code == 200
    token = _extract_csrf_token(get_resp.data)
    target = f"/login{query_string}"
    return client.post(
        target,
        data={"csrf_token": token, "email": email, "password": password},
        environ_base={"REMOTE_ADDR": remote_addr},
        follow_redirects=False,
    )


def test_registration_uses_argon2_and_blocks_role_escalation(app, client):
    """Registration hashes passwords with Argon2id and ignores client-supplied role."""
    resp = _register_user(
        client,
        full_name="Gunji Nandini",
        email="  Nandini@Example.com ",
        password="Vault@Strong2026!",
        extra_fields={"role": "admin"},
    )
    assert resp.status_code == 302
    assert "/login" in resp.headers["Location"]

    with app.app_context():
        user = NandiniUser.query.filter_by(email="nandini@example.com").first()
        assert user is not None
        assert user.password_hash.startswith("$argon2id$")
        assert "Vault@Strong2026!" not in user.password_hash
        assert user.role == "user"


def test_duplicate_email_and_weak_password_rejected(app, client):
    """Duplicate normalized emails and weak passwords are rejected server-side."""
    first = _register_user(client, "User One", "dup@example.com", "Strong#Pass123")
    assert first.status_code == 302

    dup = _register_user(client, "User Two", "DUP@example.com", "Strong#Pass123")
    assert dup.status_code == 200
    assert b"already exists" in dup.data

    weak = _register_user(client, "Weak User", "weak@example.com", "weakpass")
    assert weak.status_code == 200
    with app.app_context():
        assert NandiniUser.query.filter_by(email="weak@example.com").first() is None


def test_protected_route_requires_login_and_cookie_is_hardened(client):
    """Unauthenticated /dashboard redirects to /login; authenticated session sets HttpOnly cookie."""
    anon_resp = client.get("/dashboard", follow_redirects=False)
    assert anon_resp.status_code == 302
    assert "/login" in anon_resp.headers["Location"]

    _register_user(client, "Gunji Nandini", "auth@example.com", "Secure@Vault2026")
    login_resp = _login_user(client, "auth@example.com", "Secure@Vault2026")
    assert login_resp.status_code == 302
    assert "/dashboard" in login_resp.headers["Location"]

    set_cookie_headers = login_resp.headers.getlist("Set-Cookie")
    assert any("HttpOnly" in hdr and "SameSite=Lax" in hdr for hdr in set_cookie_headers)

    dash_resp = client.get("/dashboard")
    assert dash_resp.status_code == 200
    assert b"Gunji Nandini" in dash_resp.data


def test_csrf_blocks_forged_register_login_and_logout(client):
    """POST endpoints reject requests lacking a valid CSRF token."""
    reg_no_csrf = client.post(
        "/register",
        data={
            "full_name": "Attacker",
            "email": "attacker@example.com",
            "password": "Strong@Password1",
            "confirm_password": "Strong@Password1",
        },
    )
    assert reg_no_csrf.status_code == 400

    _register_user(client, "Real User", "real@example.com", "Strong@Password1")
    login_no_csrf = client.post(
        "/login",
        data={"email": "real@example.com", "password": "Strong@Password1"},
    )
    assert login_no_csrf.status_code == 400

    _login_user(client, "real@example.com", "Strong@Password1")
    logout_no_csrf = client.post("/logout")
    assert logout_no_csrf.status_code == 400

    # Valid CSRF logout clears session immediately
    dash = client.get("/dashboard")
    logout_token = _extract_csrf_token(dash.data)
    logout_ok = client.post("/logout", data={"csrf_token": logout_token}, follow_redirects=False)
    assert logout_ok.status_code == 302
    assert client.get("/dashboard", follow_redirects=False).status_code == 302


def test_open_redirect_prevented_on_login_next(client):
    """External or protocol-relative ?next= targets are ignored after login."""
    _register_user(client, "Redirect Test", "redir@example.com", "Strong@Password1")

    ext_resp = _login_user(
        client,
        "redir@example.com",
        "Strong@Password1",
        query_string="?next=https://evil.example/phish",
    )
    assert ext_resp.status_code == 302
    assert ext_resp.headers["Location"].endswith("/dashboard")

    # Sign out before testing protocol-relative redirect
    dash = client.get("/dashboard")
    client.post("/logout", data={"csrf_token": _extract_csrf_token(dash.data)})

    proto_rel_resp = _login_user(
        client,
        "redir@example.com",
        "Strong@Password1",
        query_string="?next=//evil.example/phish",
    )
    assert proto_rel_resp.status_code == 302
    assert proto_rel_resp.headers["Location"].endswith("/dashboard")


def test_account_lockout_and_inactive_user_blocked(app, client):
    """Repeated failed logins lock the account; deactivated accounts cannot sign in."""
    _register_user(client, "Lock Test", "lock@example.com", "Strong@Password1")

    for _ in range(3):
        bad = _login_user(client, "lock@example.com", "WrongPassword!")
        assert bad.status_code == 200

    # Even the correct password must fail while locked
    blocked = _login_user(client, "lock@example.com", "Strong@Password1")
    assert blocked.status_code == 200
    assert b"temporarily locked" in blocked.data

    # Deactivated account cannot log in
    with app.app_context():
        user = NandiniUser.query.filter_by(email="lock@example.com").first()
        user.locked_until = None
        user.failed_login_attempts = 0
        user.is_active = False
        db.session.commit()

    deactivated = _login_user(client, "lock@example.com", "Strong@Password1")
    assert deactivated.status_code == 200
    assert b"deactivated" in deactivated.data


def test_login_rate_limiting_enforced(client):
    """Exceeding login POST rate limit returns HTTP 429."""
    _register_user(client, "Rate User", "rate@example.com", "Strong@Password1")

    statuses = []
    for _ in range(11):
        resp = _login_user(
            client,
            "unknown@example.com",
            "WrongPass!",
            remote_addr="10.20.30.40",
        )
        statuses.append(resp.status_code)

    assert 429 in statuses
