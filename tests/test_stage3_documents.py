"""Stage 3 security tests: private encrypted uploads, magic-byte validation, G1/G4 isolation."""

import hashlib
import io
import re
from pathlib import Path

import pytest
from cryptography.fernet import Fernet

from vault_app import create_nandini_vault_app
from vault_app.extensions import db, limiter
from vault_app.models import NandiniDocument
from vault_app.services.storage_service import (
    read_and_decrypt_file,
    resolve_private_path,
)


def _extract_csrf_token(html_bytes: bytes) -> str:
    match = re.search(r'name="csrf_token"[^>]*value="([^"]+)"', html_bytes.decode("utf-8"))
    assert match is not None
    return match.group(1)


@pytest.fixture()
def app(tmp_path):
    """Isolated Flask app with explicit Fernet key and 1 MB upload cap for tests."""
    db_file = tmp_path / "test_stage3.db"
    storage_dir = tmp_path / "private_storage"

    flask_app = create_nandini_vault_app(
        config_name="testing",
        config_overrides={
            "SQLALCHEMY_DATABASE_URI": f"sqlite:///{db_file}",
            "TRUSTVAULT_STORAGE_DIR": str(storage_dir),
            "SECRET_KEY": "stage3-test-secret-key",
            "TRUSTVAULT_ENCRYPTION_KEY": Fernet.generate_key().decode("ascii"),
            "MAX_UPLOAD_MB": 1,
            "MAX_CONTENT_LENGTH": 1024 * 1024,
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


def test_upload_encrypts_at_rest_computes_sha256_and_blocks_static_access(app):
    """Uploaded files are encrypted outside static/, checksummed, and not named after original."""
    owner_client = _register_and_login(app, "owner3@example.com", "Gunji Nandini")

    secret_text = b"%PDF-1.4\n1 0 obj\n<< /Confidential (TopSecretBudget2026) >>\nendobj\n"
    expected_sha = hashlib.sha256(secret_text).hexdigest()

    upload_page = owner_client.get("/documents/upload")
    assert upload_page.status_code == 200
    resp = owner_client.post(
        "/documents/upload",
        data={
            "csrf_token": _extract_csrf_token(upload_page.data),
            "title": "Board Budget PDF",
            "document": (io.BytesIO(secret_text), "../../secret_budget.pdf", "application/pdf"),
        },
        content_type="multipart/form-data",
        follow_redirects=False,
    )
    assert resp.status_code == 302

    with app.app_context():
        doc = NandiniDocument.query.filter_by(title="Board Budget PDF").first()
        assert doc is not None
        assert doc.original_filename == "secret_budget.pdf"
        assert doc.storage_key.endswith(".enc")
        assert "secret_budget" not in doc.storage_key
        assert doc.sha256_checksum == expected_sha
        assert doc.file_size == len(secret_text)

        stored_path = Path(app.config["TRUSTVAULT_STORAGE_DIR"]) / doc.storage_key
        assert stored_path.is_file()
        disk_bytes = stored_path.read_bytes()
        assert b"TopSecretBudget2026" not in disk_bytes  # Plaintext never written to disk

        decrypted = read_and_decrypt_file(doc.storage_key, expected_sha256=doc.sha256_checksum)
        assert decrypted == secret_text

        with pytest.raises(ValueError, match="SHA-256 mismatch"):
            read_and_decrypt_file(doc.storage_key, expected_sha256="0" * 64)

        # Static route must not expose uploaded files
        static_probe = owner_client.get(f"/static/{doc.storage_key}")
        assert static_probe.status_code == 404


def test_path_traversal_storage_key_rejected(app):
    """resolve_private_path rejects any directory traversal or nested path keys."""
    with app.app_context():
        for bad_key in ("../secret.enc", "..\\secret.enc", "sub/file.enc", ""):
            with pytest.raises(ValueError):
                resolve_private_path(bad_key)


def test_malicious_spoofed_and_oversized_uploads_rejected(app):
    """Reject disguised executables, HTML scripts, disallowed extensions, empty, and oversized files."""
    client = _register_and_login(app, "validator@example.com", "Validator User")

    cases = [
        ("Bad Extension", "payload.exe", b"MZ\x90\x00binary", "application/octet-stream", 200),
        ("Spoofed PDF", "fake.pdf", b"MZ\x90\x00not-a-pdf", "application/pdf", 200),
        ("HTML in TXT", "xss.txt", b"<script>alert(1)</script>", "text/plain", 200),
        ("Empty TXT", "empty.txt", b"", "text/plain", 200),
    ]

    for title, filename, payload, mime, expected_status in cases:
        page = client.get("/documents/upload")
        resp = client.post(
            "/documents/upload",
            data={
                "csrf_token": _extract_csrf_token(page.data),
                "title": title,
                "document": (io.BytesIO(payload), filename, mime),
            },
            content_type="multipart/form-data",
        )
        assert resp.status_code == expected_status

    # Oversized upload (> 1 MB test limit) triggers HTTP 413
    page = client.get("/documents/upload")
    oversized = b"%PDF-1.4\n" + (b"A" * (1024 * 1024 + 100))
    big_resp = client.post(
        "/documents/upload",
        data={
            "csrf_token": _extract_csrf_token(page.data),
            "title": "Too Big PDF",
            "document": (io.BytesIO(oversized), "huge.pdf", "application/pdf"),
        },
        content_type="multipart/form-data",
    )
    assert big_resp.status_code == 413

    with app.app_context():
        assert NandiniDocument.query.count() == 0


def test_private_by_default_and_owner_only_delete_enforced(app):
    """Unshared documents cannot be viewed or deleted by another user (G1 & G4)."""
    owner_client = _register_and_login(app, "alice3@example.com", "Alice Owner")
    stranger_client = _register_and_login(app, "bob3@example.com", "Bob Stranger")

    upload_page = owner_client.get("/documents/upload")
    owner_client.post(
        "/documents/upload",
        data={
            "csrf_token": _extract_csrf_token(upload_page.data),
            "title": "Alice Private Notes",
            "document": (io.BytesIO(b"Confidential notes for Alice only."), "notes.txt", "text/plain"),
        },
        content_type="multipart/form-data",
    )

    with app.app_context():
        doc = NandiniDocument.query.filter_by(title="Alice Private Notes").first()
        assert doc is not None
        doc_id = doc.id
        storage_key = doc.storage_key

    # Stranger cannot view details of Alice's unshared document (G1)
    stranger_detail = stranger_client.get(f"/documents/{doc_id}")
    assert stranger_detail.status_code == 403

    # Stranger does not see document in My Documents or Shared With Me
    assert b"Alice Private Notes" not in stranger_client.get("/documents/mine").data
    assert b"Alice Private Notes" not in stranger_client.get("/documents/shared").data

    # Stranger cannot delete Alice's document (G4)
    stranger_dash = stranger_client.get("/dashboard")
    stranger_del = stranger_client.post(
        f"/documents/{doc_id}/delete",
        data={"csrf_token": _extract_csrf_token(stranger_dash.data)},
    )
    assert stranger_del.status_code == 403

    with app.app_context():
        assert db.session.get(NandiniDocument, doc_id) is not None
        assert (Path(app.config["TRUSTVAULT_STORAGE_DIR"]) / storage_key).is_file()

    # Owner CAN delete their own document and encrypted file is removed
    owner_detail = owner_client.get(f"/documents/{doc_id}")
    assert owner_detail.status_code == 200
    owner_del = owner_client.post(
        f"/documents/{doc_id}/delete",
        data={"csrf_token": _extract_csrf_token(owner_detail.data)},
        follow_redirects=False,
    )
    assert owner_del.status_code == 302

    with app.app_context():
        assert db.session.get(NandiniDocument, doc_id) is None
        assert not (Path(app.config["TRUSTVAULT_STORAGE_DIR"]) / storage_key).exists()
