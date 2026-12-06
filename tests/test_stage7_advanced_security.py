"""Stage 7 advanced security tests: session hijack/expiry, CSRF, MIME spoof, disk tamper, concurrency."""

import io
import re
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from pathlib import Path

import pytest
from cryptography.fernet import Fernet

from vault_app import create_nandini_vault_app
from vault_app.extensions import db, limiter
from vault_app.models import NandiniDocument, NandiniDocumentShare
from vault_app.services.storage_service import read_and_decrypt_file


def _extract_csrf_token(html_bytes: bytes) -> str:
    match = re.search(r'name="csrf_token"[^>]*value="([^"]+)"', html_bytes.decode("utf-8"))
    assert match is not None
    return match.group(1)


@pytest.fixture()
def app(tmp_path):
    """Isolated Flask app for Stage 7 advanced security tests."""
    db_file = tmp_path / "test_stage7.db"
    storage_dir = tmp_path / "private_storage"

    flask_app = create_nandini_vault_app(
        config_name="testing",
        config_overrides={
            "SQLALCHEMY_DATABASE_URI": f"sqlite:///{db_file}",
            "TRUSTVAULT_STORAGE_DIR": str(storage_dir),
            "SECRET_KEY": "stage7-test-secret-key",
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


def _register_and_login(app, email: str, full_name: str, user_agent: str | None = None):
    client = app.test_client()
    headers = {"User-Agent": user_agent} if user_agent else {}
    reg_page = client.get("/register", headers=headers)
    client.post(
        "/register",
        headers=headers,
        data={
            "csrf_token": _extract_csrf_token(reg_page.data),
            "full_name": full_name,
            "email": email,
            "password": "Vault@Strong2026!",
            "confirm_password": "Vault@Strong2026!",
        },
    )
    login_page = client.get("/login", headers=headers)
    resp = client.post(
        "/login",
        headers=headers,
        data={
            "csrf_token": _extract_csrf_token(login_page.data),
            "email": email,
            "password": "Vault@Strong2026!",
        },
    )
    assert resp.status_code == 302
    return client


def _upload_doc(app, client, title: str, filename: str, payload: bytes, mime: str) -> str:
    page = client.get("/documents/upload")
    resp = client.post(
        "/documents/upload",
        data={
            "csrf_token": _extract_csrf_token(page.data),
            "title": title,
            "document": (io.BytesIO(payload), filename, mime),
        },
        content_type="multipart/form-data",
        follow_redirects=False,
    )
    assert resp.status_code == 302
    with app.app_context():
        return NandiniDocument.query.filter_by(title=title).first().id


def test_session_strong_protection_blocks_user_agent_hijack_and_expiry(tmp_path):
    """Changing User-Agent invalidates strong session; expired cookie is rejected."""
    db_file = tmp_path / "test_session_sec.db"
    flask_app = create_nandini_vault_app(
        config_name="testing",
        config_overrides={
            "SQLALCHEMY_DATABASE_URI": f"sqlite:///{db_file}",
            "TRUSTVAULT_STORAGE_DIR": str(tmp_path / "private_storage"),
            "SECRET_KEY": "session-expiry-test-key",
            "TRUSTVAULT_ENCRYPTION_KEY": Fernet.generate_key().decode("ascii"),
            "PERMANENT_SESSION_LIFETIME": timedelta(seconds=1),
        },
    )
    with flask_app.app_context():
        db.create_all()

    try:
        client = _register_and_login(
            flask_app,
            "sess@example.com",
            "Session User",
            user_agent="Browser-A/1.0",
        )
        assert client.get("/dashboard", headers={"User-Agent": "Browser-A/1.0"}).status_code == 200

        # Hijacked cookie replayed from a different User-Agent is invalidated by strong protection
        hijack_resp = client.get(
            "/dashboard",
            headers={"User-Agent": "AttackerCurl/9.9"},
            follow_redirects=False,
        )
        assert hijack_resp.status_code == 302
        assert "/login" in hijack_resp.headers["Location"]

        # Re-login and verify session expires after PERMANENT_SESSION_LIFETIME
        client2 = _register_and_login(
            flask_app,
            "exp@example.com",
            "Expiry User",
            user_agent="Browser-B/1.0",
        )
        time.sleep(1.2)
        expired_resp = client2.get(
            "/dashboard",
            headers={"User-Agent": "Browser-B/1.0"},
            follow_redirects=False,
        )
        assert expired_resp.status_code == 302
        assert "/login" in expired_resp.headers["Location"]
    finally:
        with flask_app.app_context():
            limiter.reset()
            db.session.remove()
            db.drop_all()


def test_mime_spoofing_and_ciphertext_tampering_caught(app):
    """MIME mismatch and on-disk ciphertext corruption are detected and rejected."""
    alice = _register_and_login(app, "mime7@example.com", "Alice Mime")

    # Valid PDF header declared as image/png -> rejected
    up = alice.get("/documents/upload")
    bad_mime = alice.post(
        "/documents/upload",
        data={
            "csrf_token": _extract_csrf_token(up.data),
            "title": "Spoofed MIME",
            "document": (io.BytesIO(b"%PDF-1.4\nValidHeader"), "spoof.pdf", "image/png"),
        },
        content_type="multipart/form-data",
    )
    assert bad_mime.status_code == 200
    assert b"does not match" in bad_mime.data

    # Upload a legitimate text document, then corrupt 1 byte of ciphertext on disk
    doc_id = _upload_doc(app, alice, "Disk Tamper Doc", "real.txt", b"Secret payload", "text/plain")
    with app.app_context():
        doc = db.session.get(NandiniDocument, doc_id)
        enc_path = Path(app.config["TRUSTVAULT_STORAGE_DIR"]) / doc.storage_key
        raw_enc = bytearray(enc_path.read_bytes())
        raw_enc[-5] ^= 0xFF
        enc_path.write_bytes(bytes(raw_enc))

        with pytest.raises(ValueError, match="decryption failed"):
            read_and_decrypt_file(doc.storage_key, expected_sha256=doc.sha256_checksum)


def test_cross_document_share_idor_and_csrf_on_mutations(app):
    """Share IDs cannot be tampered across documents, and CSRF blocks forged mutations."""
    alice = _register_and_login(app, "alice7@example.com", "Alice Seven")
    _register_and_login(app, "bob7@example.com", "Bob Seven")

    doc_a = _upload_doc(app, alice, "Doc A", "a.txt", b"Alpha", "text/plain")
    doc_b = _upload_doc(app, alice, "Doc B", "b.txt", b"Beta", "text/plain")

    sp_b = alice.get(f"/documents/{doc_b}/share")
    alice.post(
        f"/documents/{doc_b}/share",
        data={
            "csrf_token": _extract_csrf_token(sp_b.data),
            "recipient_email": "bob7@example.com",
            "permission": "view",
        },
    )
    with app.app_context():
        share_b_id = NandiniDocumentShare.query.filter_by(document_id=doc_b).first().id

    # Cross-document share_id IDOR: trying to modify/revoke share_b via doc_a fails (404)
    sp_a = alice.get(f"/documents/{doc_a}/share")
    csrf = _extract_csrf_token(sp_a.data)
    assert (
        alice.post(
            f"/documents/{doc_a}/shares/{share_b_id}/permission",
            data={"csrf_token": csrf, "permission": "download"},
        ).status_code
        == 404
    )
    assert (
        alice.post(
            f"/documents/{doc_a}/shares/{share_b_id}/revoke",
            data={"csrf_token": csrf},
        ).status_code
        == 404
    )

    with app.app_context():
        share_b = db.session.get(NandiniDocumentShare, share_b_id)
        assert share_b.is_active is True
        assert share_b.permission == "view"

    # Missing CSRF token blocked with 400 on every mutation route
    assert alice.post(f"/documents/{doc_b}/share", data={"recipient_email": "bob7@example.com"}).status_code == 400
    assert alice.post(f"/documents/{doc_b}/shares/{share_b_id}/permission", data={"permission": "download"}).status_code == 400
    assert alice.post(f"/documents/{doc_b}/shares/{share_b_id}/revoke").status_code == 400
    assert alice.post(f"/documents/{doc_b}/delete").status_code == 400


def test_concurrent_revoke_and_download_never_leaks_after_revocation(app):
    """Interleaved/concurrent download and revoke requests enforce immediate refusal post-revoke."""
    alice = _register_and_login(app, "conc_alice@example.com", "Alice Conc")
    bob = _register_and_login(app, "conc_bob@example.com", "Bob Conc")

    doc_id = _upload_doc(app, alice, "Concurrent Doc", "conc.txt", b"Concurrent secret", "text/plain")
    sp = alice.get(f"/documents/{doc_id}/share")
    alice.post(
        f"/documents/{doc_id}/share",
        data={
            "csrf_token": _extract_csrf_token(sp.data),
            "recipient_email": "conc_bob@example.com",
            "permission": "download",
        },
    )
    with app.app_context():
        share_id = NandiniDocumentShare.query.filter_by(document_id=doc_id).first().id

    sp_rev = alice.get(f"/documents/{doc_id}/share")
    rev_csrf = _extract_csrf_token(sp_rev.data)

    def _revoke_worker():
        time.sleep(0.02)
        return alice.post(
            f"/documents/{doc_id}/shares/{share_id}/revoke",
            data={"csrf_token": rev_csrf},
            follow_redirects=False,
        ).status_code

    def _download_worker():
        statuses = []
        for _ in range(8):
            statuses.append(bob.get(f"/documents/{doc_id}/download").status_code)
            time.sleep(0.01)
        return statuses

    with ThreadPoolExecutor(max_workers=2) as pool:
        rev_future = pool.submit(_revoke_worker)
        dl_future = pool.submit(_download_worker)
        rev_status = rev_future.result()
        dl_statuses = dl_future.result()

    assert rev_status == 302
    assert all(code in (200, 403) for code in dl_statuses)
    # Every download after revoke finishes must be strictly 403
    assert bob.get(f"/documents/{doc_id}/download").status_code == 403
