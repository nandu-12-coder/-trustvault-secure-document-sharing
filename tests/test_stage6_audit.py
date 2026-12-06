"""Stage 6 tests: exact-once audit logging, hash-chain verification, tamper detection, G5."""

import io
import re

import pytest
from cryptography.fernet import Fernet
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from werkzeug.datastructures import FileStorage

from vault_app import create_nandini_vault_app
from vault_app.extensions import db, limiter
from vault_app.models import (
    NandiniAuditLog,
    NandiniDocument,
    NandiniDocumentShare,
    NandiniUser,
)
from vault_app.services.audit_service import verify_nandini_audit_chain
from vault_app.services.document_service import upload_nandini_document


def _extract_csrf_token(html_bytes: bytes) -> str:
    match = re.search(r'name="csrf_token"[^>]*value="([^"]+)"', html_bytes.decode("utf-8"))
    assert match is not None
    return match.group(1)


@pytest.fixture()
def app(tmp_path):
    """Isolated Flask app for Stage 6 audit trail and tamper-evidence tests."""
    db_file = tmp_path / "test_stage6.db"
    storage_dir = tmp_path / "private_storage"

    flask_app = create_nandini_vault_app(
        config_name="testing",
        config_overrides={
            "SQLALCHEMY_DATABASE_URI": f"sqlite:///{db_file}",
            "TRUSTVAULT_STORAGE_DIR": str(storage_dir),
            "SECRET_KEY": "stage6-test-secret-key",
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


def _register_and_login(app, email: str, full_name: str, make_admin: bool = False):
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
    if make_admin:
        with app.app_context():
            u = NandiniUser.query.filter_by(email=email.lower()).first()
            u.role = "admin"
            db.session.commit()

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


def test_g5_exact_once_lifecycle_and_hash_chain_integrity(app):
    """Every lifecycle action writes exactly one chained audit entry and survives deletion."""
    alice = _register_and_login(app, "alice6@example.com", "Alice Owner")
    bob = _register_and_login(app, "bob6@example.com", "Bob Colleague")
    admin = _register_and_login(app, "admin6@example.com", "Audit Admin", make_admin=True)

    # 1. Upload PDF
    up = alice.get("/documents/upload")
    alice.post(
        "/documents/upload",
        data={
            "csrf_token": _extract_csrf_token(up.data),
            "title": "Audit Lifecycle PDF",
            "document": (io.BytesIO(b"%PDF-1.4\nAuditTest"), "audit.pdf", "application/pdf"),
        },
        content_type="multipart/form-data",
    )
    with app.app_context():
        doc_id = NandiniDocument.query.filter_by(title="Audit Lifecycle PDF").first().id

    # 2. Share (view)
    sp = alice.get(f"/documents/{doc_id}/share")
    alice.post(
        f"/documents/{doc_id}/share",
        data={
            "csrf_token": _extract_csrf_token(sp.data),
            "recipient_email": "bob6@example.com",
            "permission": "view",
        },
    )

    # 3. Bob views preview AND loads /content -> must write EXACTLY ONE document_view entry
    assert bob.get(f"/documents/{doc_id}/view").status_code == 200
    assert bob.get(f"/documents/{doc_id}/content").status_code == 200

    # 4. Update permission to download
    with app.app_context():
        share_id = NandiniDocumentShare.query.filter_by(document_id=doc_id).first().id
    sp2 = alice.get(f"/documents/{doc_id}/share")
    alice.post(
        f"/documents/{doc_id}/shares/{share_id}/permission",
        data={"csrf_token": _extract_csrf_token(sp2.data), "permission": "download"},
    )

    # 5. Bob downloads
    assert bob.get(f"/documents/{doc_id}/download").status_code == 200

    # 6. Revoke share & Bob attempts revoked download
    sp3 = alice.get(f"/documents/{doc_id}/share")
    alice.post(
        f"/documents/{doc_id}/shares/{share_id}/revoke",
        data={"csrf_token": _extract_csrf_token(sp3.data)},
    )
    assert bob.get(f"/documents/{doc_id}/download").status_code == 403

    # 7. Owner deletes document -> audit logs remain intact
    det = alice.get(f"/documents/{doc_id}")
    alice.post(
        f"/documents/{doc_id}/delete",
        data={"csrf_token": _extract_csrf_token(det.data)},
    )

    with app.app_context():
        doc_actions = [
            row.action
            for row in NandiniAuditLog.query.filter_by(document_id=doc_id)
            .order_by(NandiniAuditLog.sequence_number.asc())
            .all()
        ]
        assert doc_actions == [
            "document_upload",
            "document_share",
            "document_view",
            "permission_update",
            "document_download",
            "share_revoked",
            "unauthorized_access",
            "document_delete",
        ]

        report = verify_nandini_audit_chain()
        assert report["valid"] is True
        assert report["total_events"] == 11  # 3 logins + 8 document events

    # Owner can still view the deleted document's audit log; admin verifies via API
    assert alice.get(f"/documents/{doc_id}/audit").status_code == 200
    assert bob.get(f"/documents/{doc_id}/audit").status_code == 403
    assert bob.get("/api/audit/verify").status_code == 403

    verify_resp = admin.get("/api/audit/verify")
    assert verify_resp.status_code == 200
    assert verify_resp.get_json()["valid"] is True


def test_g5_append_only_orm_block_and_tamper_detection(app):
    """ORM blocks audit modification/deletion; raw SQL tampering is caught by hash-chain check."""
    alice = _register_and_login(app, "tamper_owner@example.com", "Tamper Owner")
    up = alice.get("/documents/upload")
    alice.post(
        "/documents/upload",
        data={
            "csrf_token": _extract_csrf_token(up.data),
            "title": "Tamper Check File",
            "document": (io.BytesIO(b"Integrity check payload"), "check.txt", "text/plain"),
        },
        content_type="multipart/form-data",
    )

    with app.app_context():
        # ORM modification and deletion must be refused
        first_log = NandiniAuditLog.query.order_by(NandiniAuditLog.sequence_number.asc()).first()
        first_log.action = "forged_action"
        with pytest.raises(PermissionError):
            db.session.commit()
        db.session.rollback()

        first_log = NandiniAuditLog.query.order_by(NandiniAuditLog.sequence_number.asc()).first()
        db.session.delete(first_log)
        with pytest.raises(PermissionError):
            db.session.commit()
        db.session.rollback()

        assert verify_nandini_audit_chain()["valid"] is True

        # Simulate out-of-band raw SQL tampering on row #2
        db.session.execute(
            text("UPDATE audit_logs SET details_json = :val WHERE sequence_number = 2"),
            {"val": '{"tampered":true}'},
        )
        db.session.commit()

        tamper_report = verify_nandini_audit_chain()
        assert tamper_report["valid"] is False
        assert tamper_report["broken_sequence"] == 2
        assert "tampering detected" in tamper_report["reason"].lower()

        # Simulate raw SQL row deletion leaving a sequence gap
        db.session.execute(text("DELETE FROM audit_logs WHERE sequence_number = 1"))
        db.session.commit()

        gap_report = verify_nandini_audit_chain()
        assert gap_report["valid"] is False
        assert gap_report["broken_sequence"] == 1


def test_owner_audit_scope_isolation_and_rollback_atomicity(app, monkeypatch):
    """Owners cannot see other owners' document logs, and failed DB commits leave zero phantom logs."""
    alice = _register_and_login(app, "scope_alice@example.com", "Alice Scope")
    bob = _register_and_login(app, "scope_bob@example.com", "Bob Scope")

    up = alice.get("/documents/upload")
    alice.post(
        "/documents/upload",
        data={
            "csrf_token": _extract_csrf_token(up.data),
            "title": "Alice Secret Audit Doc",
            "document": (io.BytesIO(b"Alice private text"), "alice.txt", "text/plain"),
        },
        content_type="multipart/form-data",
    )

    with app.app_context():
        doc_id = NandiniDocument.query.filter_by(title="Alice Secret Audit Doc").first().id

    # Bob's /audit must not reveal Alice's upload title or document_id
    bob_audit = bob.get("/audit")
    assert bob_audit.status_code == 200
    assert doc_id[:12].encode() not in bob_audit.data
    assert bob.get(f"/documents/{doc_id}/audit").status_code == 403

    # Simulate DB commit failure during upload -> neither document nor upload audit entry persists
    with app.app_context():
        before_count = NandiniAuditLog.query.count()
        owner = NandiniUser.query.filter_by(email="scope_alice@example.com").first()

        def _failing_commit():
            raise SQLAlchemyError("Simulated commit failure")

        monkeypatch.setattr(db.session, "commit", _failing_commit)
        fs = FileStorage(
            stream=io.BytesIO(b"Rollback test payload"),
            filename="rollback.txt",
            content_type="text/plain",
        )
        created, err = upload_nandini_document(owner, "Should Rollback", fs)
        assert created is None
        assert "database error" in err.lower()
        monkeypatch.undo()

        assert NandiniDocument.query.filter_by(title="Should Rollback").first() is None
        assert NandiniAuditLog.query.count() == before_count
