"""Stage 4 security tests: user search, sharing, permission updates, duplicates, G3/G4."""

import io
import re

import pytest
from cryptography.fernet import Fernet

from vault_app import create_nandini_vault_app
from vault_app.extensions import db, limiter
from vault_app.models import NandiniDocument, NandiniDocumentShare


def _extract_csrf_token(html_bytes: bytes) -> str:
    match = re.search(r'name="csrf_token"[^>]*value="([^"]+)"', html_bytes.decode("utf-8"))
    assert match is not None
    return match.group(1)


@pytest.fixture()
def app(tmp_path):
    """Isolated Flask app for Stage 4 sharing and permission tests."""
    db_file = tmp_path / "test_stage4.db"
    storage_dir = tmp_path / "private_storage"

    flask_app = create_nandini_vault_app(
        config_name="testing",
        config_overrides={
            "SQLALCHEMY_DATABASE_URI": f"sqlite:///{db_file}",
            "TRUSTVAULT_STORAGE_DIR": str(storage_dir),
            "SECRET_KEY": "stage4-test-secret-key",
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


def _register_and_login(app, email: str, full_name: str):
    client = app.test_client()
    reg_page = client.get("/register")
    client.post(
        "/register",
        data={
            "csrf_token": _extract_csrf_token(reg_page.data),
            "full_name": full_name,
            "email": email,
            "password": "Vault@Strong2026!",
            "confirm_password": "Vault@Strong2026!",
        },
    )
    login_page = client.get("/login")
    resp = client.post(
        "/login",
        data={
            "csrf_token": _extract_csrf_token(login_page.data),
            "email": email,
            "password": "Vault@Strong2026!",
        },
    )
    assert resp.status_code == 302
    return client


def _upload_doc(client, title: str):
    page = client.get("/documents/upload")
    resp = client.post(
        "/documents/upload",
        data={
            "csrf_token": _extract_csrf_token(page.data),
            "title": title,
            "document": (io.BytesIO(b"Confidential Stage 4 content"), "brief.txt", "text/plain"),
        },
        content_type="multipart/form-data",
        follow_redirects=False,
    )
    assert resp.status_code == 302
    return NandiniDocument.query.filter_by(title=title).first()


def test_user_email_search_excludes_self_and_sensitive_fields(app):
    """Email search returns matching colleagues without exposing password hashes or self."""
    alice = _register_and_login(app, "alice4@example.com", "Alice Owner")
    _register_and_login(app, "colleague4@example.com", "Colleague Four")

    short_q = alice.get("/api/users/search?q=a")
    assert short_q.status_code == 200
    assert short_q.get_json()["users"] == []

    match_q = alice.get("/api/users/search?q=colleague4")
    assert match_q.status_code == 200
    users = match_q.get_json()["users"]
    assert len(users) == 1
    assert users[0]["email"] == "colleague4@example.com"
    assert "password_hash" not in users[0]

    self_q = alice.get("/api/users/search?q=alice4")
    assert self_q.get_json()["users"] == []


def test_owner_can_share_update_permission_and_block_duplicates(app):
    """Owner grants view, updates to download, and duplicate/self/invalid shares fail."""
    alice = _register_and_login(app, "alice_share@example.com", "Alice Owner")
    bob = _register_and_login(app, "bob_share@example.com", "Bob Recipient")

    with app.app_context():
        doc = _upload_doc(alice, "Project Roadmap")
        doc_id = doc.id

    share_page = alice.get(f"/documents/{doc_id}/share")
    assert share_page.status_code == 200

    # Grant view permission
    grant_resp = alice.post(
        f"/documents/{doc_id}/share",
        data={
            "csrf_token": _extract_csrf_token(share_page.data),
            "recipient_email": "bob_share@example.com",
            "permission": "view",
        },
        follow_redirects=False,
    )
    assert grant_resp.status_code == 302

    # Recipient sees document on Shared With Me
    shared_list = bob.get("/documents/shared")
    assert shared_list.status_code == 200
    assert b"Project Roadmap" in shared_list.data

    # Duplicate active share must be rejected (409)
    share_page_2 = alice.get(f"/documents/{doc_id}/share")
    dup_resp = alice.post(
        f"/documents/{doc_id}/share",
        data={
            "csrf_token": _extract_csrf_token(share_page_2.data),
            "recipient_email": "bob_share@example.com",
            "permission": "download",
        },
    )
    assert dup_resp.status_code == 409
    assert b"already actively shared" in dup_resp.data

    # Self-share must be rejected (400)
    self_resp = alice.post(
        f"/documents/{doc_id}/share",
        data={
            "csrf_token": _extract_csrf_token(dup_resp.data),
            "recipient_email": "alice_share@example.com",
            "permission": "view",
        },
    )
    assert self_resp.status_code == 400

    # Unknown user must be rejected (404)
    missing_resp = alice.post(
        f"/documents/{doc_id}/share",
        data={
            "csrf_token": _extract_csrf_token(self_resp.data),
            "recipient_email": "nobody@example.com",
            "permission": "view",
        },
    )
    assert missing_resp.status_code == 404

    # Update permission from view -> download
    with app.app_context():
        share = NandiniDocumentShare.query.filter_by(document_id=doc_id).first()
        assert share.permission == "view"
        share_id = share.id

    update_resp = alice.post(
        f"/documents/{doc_id}/shares/{share_id}/permission",
        data={
            "csrf_token": _extract_csrf_token(missing_resp.data),
            "permission": "download",
        },
        follow_redirects=False,
    )
    assert update_resp.status_code == 302

    with app.app_context():
        updated = db.session.get(NandiniDocumentShare, share_id)
        assert updated.permission == "download"


def test_non_owner_and_recipient_cannot_manage_sharing(app):
    """Only the document owner can view or modify sharing controls (G3 & G4)."""
    alice = _register_and_login(app, "alice_g4@example.com", "Alice Owner")
    bob = _register_and_login(app, "bob_g4@example.com", "Bob Shared")
    eve = _register_and_login(app, "eve_g4@example.com", "Eve Outsider")

    with app.app_context():
        doc = _upload_doc(alice, "Owner Only Controls")
        doc_id = doc.id

    alice_share = alice.get(f"/documents/{doc_id}/share")
    alice.post(
        f"/documents/{doc_id}/share",
        data={
            "csrf_token": _extract_csrf_token(alice_share.data),
            "recipient_email": "bob_g4@example.com",
            "permission": "download",
        },
    )

    with app.app_context():
        share_id = NandiniDocumentShare.query.filter_by(document_id=doc_id).first().id

    # Even Bob (who has download permission) cannot open or post to share management
    assert bob.get(f"/documents/{doc_id}/share").status_code == 403
    bob_dash = bob.get("/dashboard")
    bob_csrf = _extract_csrf_token(bob_dash.data)
    assert (
        bob.post(
            f"/documents/{doc_id}/share",
            data={
                "csrf_token": bob_csrf,
                "recipient_email": "eve_g4@example.com",
                "permission": "view",
            },
        ).status_code
        == 403
    )
    assert (
        bob.post(
            f"/documents/{doc_id}/shares/{share_id}/permission",
            data={"csrf_token": bob_csrf, "permission": "view"},
        ).status_code
        == 403
    )

    # Eve (outsider) is also blocked with 403
    assert eve.get(f"/documents/{doc_id}/share").status_code == 403
    eve_dash = eve.get("/dashboard")
    assert (
        eve.post(
            f"/documents/{doc_id}/share",
            data={
                "csrf_token": _extract_csrf_token(eve_dash.data),
                "recipient_email": "eve_g4@example.com",
                "permission": "download",
            },
        ).status_code
        == 403
    )
