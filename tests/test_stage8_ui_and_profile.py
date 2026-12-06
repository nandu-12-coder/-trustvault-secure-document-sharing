"""Stage 8 tests: landing page, user profile, password change, UI status, security headers."""

import io
import re

import pytest
from cryptography.fernet import Fernet

from vault_app import create_nandini_vault_app
from vault_app.extensions import db, limiter
from vault_app.models import NandiniAuditLog, NandiniDocument
from vault_app.services.audit_service import verify_nandini_audit_chain


def _extract_csrf_token(html_bytes: bytes) -> str:
    match = re.search(r'name="csrf_token"[^>]*value="([^"]+)"', html_bytes.decode("utf-8"))
    assert match is not None
    return match.group(1)


@pytest.fixture()
def app(tmp_path):
    """Isolated Flask app for Stage 8 UI and profile verification."""
    db_file = tmp_path / "test_stage8.db"
    storage_dir = tmp_path / "private_storage"

    flask_app = create_nandini_vault_app(
        config_name="testing",
        config_overrides={
            "SQLALCHEMY_DATABASE_URI": f"sqlite:///{db_file}",
            "TRUSTVAULT_STORAGE_DIR": str(storage_dir),
            "SECRET_KEY": "stage8-test-secret-key",
            "TRUSTVAULT_ENCRYPTION_KEY": Fernet.generate_key().decode("ascii"),
        },
    )
    with flask_app.app_context():
        db.create_all()

    yield flask_app

    with flask_app.app_context():
        limiter.reset()
        db.session.remove()
        db.drop_all()


def _register_and_login(app, email: str, full_name: str, password: str = "Vault@Strong2026!"):
    client = app.test_client()
    reg_page = client.get("/register")
    client.post(
        "/register",
        data={
            "csrf_token": _extract_csrf_token(reg_page.data),
            "full_name": full_name,
            "email": email,
            "password": password,
            "confirm_password": password,
        },
    )
    login_page = client.get("/login")
    resp = client.post(
        "/login",
        data={
            "csrf_token": _extract_csrf_token(login_page.data),
            "email": email,
            "password": password,
        },
    )
    assert resp.status_code == 302
    return client


def test_landing_page_and_security_headers(app):
    """Landing page renders public TrustVault overview with browser security headers."""
    client = app.test_client()
    resp = client.get("/")
    assert resp.status_code == 200
    assert b"Zero-Trust Document Sharing" in resp.data
    assert resp.headers["X-Frame-Options"] == "SAMEORIGIN"
    assert resp.headers["X-Content-Type-Options"] == "nosniff"
    assert resp.headers["Referrer-Policy"] == "strict-origin-when-cross-origin"


def test_profile_and_password_change_flow(app):
    """Profile page requires login, verifies current password, audits change, and updates login."""
    anon = app.test_client()
    assert anon.get("/profile", follow_redirects=False).status_code == 302

    client = _register_and_login(app, "nandini8@example.com", "Gunji Nandini")
    prof = client.get("/profile")
    assert prof.status_code == 200
    assert b"Gunji Nandini" in prof.data

    # Wrong current password rejected
    bad_pw = client.post(
        "/profile",
        data={
            "csrf_token": _extract_csrf_token(prof.data),
            "current_password": "WrongPassword!1",
            "new_password": "NewVault@Strong2026!",
            "confirm_new_password": "NewVault@Strong2026!",
        },
    )
    assert bad_pw.status_code == 200
    assert b"Current password is incorrect" in bad_pw.data

    # Correct current password updates Argon2id hash and logs password_changed
    good_pw = client.post(
        "/profile",
        data={
            "csrf_token": _extract_csrf_token(bad_pw.data),
            "current_password": "Vault@Strong2026!",
            "new_password": "NewVault@Strong2026!",
            "confirm_new_password": "NewVault@Strong2026!",
        },
        follow_redirects=False,
    )
    assert good_pw.status_code == 302

    with app.app_context():
        assert NandiniAuditLog.query.filter_by(action="password_changed").count() == 1
        assert verify_nandini_audit_chain()["valid"] is True

    # Log out and verify old password fails while new password succeeds
    prof2 = client.get("/profile")
    client.post("/logout", data={"csrf_token": _extract_csrf_token(prof2.data)})

    login_p = client.get("/login")
    old_try = client.post(
        "/login",
        data={
            "csrf_token": _extract_csrf_token(login_p.data),
            "email": "nandini8@example.com",
            "password": "Vault@Strong2026!",
        },
    )
    assert old_try.status_code == 200

    new_try = client.post(
        "/login",
        data={
            "csrf_token": _extract_csrf_token(old_try.data),
            "email": "nandini8@example.com",
            "password": "NewVault@Strong2026!",
        },
        follow_redirects=False,
    )
    assert new_try.status_code == 302


def test_dashboard_and_my_documents_access_status_badges(app):
    """My Documents reflects Private vs Shared status and Dashboard shows active share counts."""
    alice = _register_and_login(app, "alice8@example.com", "Alice Eight")
    _register_and_login(app, "bob8@example.com", "Bob Eight")

    up = alice.get("/documents/upload")
    alice.post(
        "/documents/upload",
        data={
            "csrf_token": _extract_csrf_token(up.data),
            "title": "Status Badge Doc",
            "document": (io.BytesIO(b"Status check"), "status.txt", "text/plain"),
        },
        content_type="multipart/form-data",
    )

    mine_private = alice.get("/documents/mine")
    assert b"Private" in mine_private.data

    with app.app_context():
        doc_id = NandiniDocument.query.filter_by(title="Status Badge Doc").first().id

    sp = alice.get(f"/documents/{doc_id}/share")
    alice.post(
        f"/documents/{doc_id}/share",
        data={
            "csrf_token": _extract_csrf_token(sp.data),
            "recipient_email": "bob8@example.com",
            "permission": "view",
        },
    )

    mine_shared = alice.get("/documents/mine")
    assert b"Shared (1)" in mine_shared.data

    dash = alice.get("/dashboard")
    assert b"Active Shares Granted" in dash.data
