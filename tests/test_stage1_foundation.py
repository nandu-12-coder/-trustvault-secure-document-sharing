"""Stage 1 foundation tests: app factory, config safety, schema constraints, and relationships."""

from pathlib import Path

import pytest
from sqlalchemy.exc import IntegrityError

from vault_app import create_nandini_vault_app
from vault_app.config import ProductionConfig
from vault_app.extensions import db
from vault_app.models import (
    NandiniAuditLog,
    NandiniDocument,
    NandiniDocumentShare,
    NandiniUser,
)


@pytest.fixture()
def app_ctx(tmp_path):
    """Provide an isolated Flask app and clean database per test."""
    db_file = tmp_path / "test_stage1.db"
    storage_dir = tmp_path / "private_storage"

    app = create_nandini_vault_app(
        config_name="testing",
        config_overrides={
            "SQLALCHEMY_DATABASE_URI": f"sqlite:///{db_file}",
            "TRUSTVAULT_STORAGE_DIR": str(storage_dir),
        },
    )
    with app.app_context():
        db.create_all()
        yield app
        db.session.remove()
        db.drop_all()


def test_app_factory_and_health_endpoints(app_ctx):
    """App initializes cleanly, reports database health, and keeps storage outside static/."""
    client = app_ctx.test_client()

    root_resp = client.get("/")
    assert root_resp.status_code == 200
    assert b"TrustVault" in root_resp.data

    health_resp = client.get("/health")
    assert health_resp.status_code == 200
    assert health_resp.get_json()["application"] == "TrustVault"
    assert health_resp.get_json()["database"] == "connected"

    storage_path = Path(app_ctx.config["TRUSTVAULT_STORAGE_DIR"]).resolve()
    static_path = Path(app_ctx.static_folder).resolve()
    assert static_path not in storage_path.parents
    assert storage_path != static_path


def test_user_email_uniqueness_and_role_constraint(app_ctx):
    """Users must have unique emails and only allowed roles ('user' or 'admin')."""
    user_one = NandiniUser(
        full_name="Gunji Nandini",
        email="nandini@example.com",
        password_hash="placeholder-hash",
        role="user",
    )
    db.session.add(user_one)
    db.session.commit()

    duplicate_email = NandiniUser(
        full_name="Duplicate",
        email="nandini@example.com",
        password_hash="placeholder-hash",
        role="user",
    )
    db.session.add(duplicate_email)
    with pytest.raises(IntegrityError):
        db.session.commit()
    db.session.rollback()

    bad_role = NandiniUser(
        full_name="Invalid Role",
        email="badrole@example.com",
        password_hash="placeholder-hash",
        role="superadmin",
    )
    db.session.add(bad_role)
    with pytest.raises(IntegrityError):
        db.session.commit()
    db.session.rollback()


def test_document_and_share_constraints(app_ctx):
    """Verify document ownership, positive size check, valid permissions, and no duplicate/self shares."""
    owner = NandiniUser(
        full_name="Owner User",
        email="owner@example.com",
        password_hash="hash-owner",
    )
    colleague = NandiniUser(
        full_name="Colleague User",
        email="colleague@example.com",
        password_hash="hash-colleague",
    )
    db.session.add_all([owner, colleague])
    db.session.commit()

    bad_doc = NandiniDocument(
        owner_id=owner.id,
        title="Empty File",
        original_filename="empty.pdf",
        storage_key="key-empty",
        mime_type="application/pdf",
        file_size=0,
        sha256_checksum="a" * 64,
    )
    db.session.add(bad_doc)
    with pytest.raises(IntegrityError):
        db.session.commit()
    db.session.rollback()

    doc = NandiniDocument(
        owner_id=owner.id,
        title="Confidential Report",
        original_filename="report.pdf",
        storage_key="random-uuid-storage-key",
        mime_type="application/pdf",
        file_size=2048,
        sha256_checksum="b" * 64,
    )
    db.session.add(doc)
    db.session.commit()
    assert doc.owner.id == owner.id

    # Self-share must be rejected at DB constraint level
    self_share = NandiniDocumentShare(
        document_id=doc.id,
        shared_with_user_id=owner.id,
        granted_by_user_id=owner.id,
        permission="view",
    )
    db.session.add(self_share)
    with pytest.raises(IntegrityError):
        db.session.commit()
    db.session.rollback()

    # Invalid permission must be rejected
    bad_perm = NandiniDocumentShare(
        document_id=doc.id,
        shared_with_user_id=colleague.id,
        granted_by_user_id=owner.id,
        permission="admin",
    )
    db.session.add(bad_perm)
    with pytest.raises(IntegrityError):
        db.session.commit()
    db.session.rollback()

    # Valid share succeeds, duplicate share fails
    valid_share = NandiniDocumentShare(
        document_id=doc.id,
        shared_with_user_id=colleague.id,
        granted_by_user_id=owner.id,
        permission="view",
    )
    db.session.add(valid_share)
    db.session.commit()

    duplicate_share = NandiniDocumentShare(
        document_id=doc.id,
        shared_with_user_id=colleague.id,
        granted_by_user_id=owner.id,
        permission="download",
    )
    db.session.add(duplicate_share)
    with pytest.raises(IntegrityError):
        db.session.commit()
    db.session.rollback()


def test_audit_log_survives_document_deletion(app_ctx):
    """Deleting a document must preserve its audit trail for tamper-evident history (G5)."""
    owner = NandiniUser(
        full_name="Audit Owner",
        email="auditowner@example.com",
        password_hash="hash-audit",
    )
    db.session.add(owner)
    db.session.commit()

    doc = NandiniDocument(
        owner_id=owner.id,
        title="Secret Plan",
        original_filename="plan.txt",
        storage_key="storage-key-audit-test",
        mime_type="text/plain",
        file_size=512,
        sha256_checksum="c" * 64,
    )
    db.session.add(doc)
    db.session.commit()

    audit = NandiniAuditLog(
        sequence_number=1,
        actor_id=owner.id,
        action="document_upload",
        document_id=doc.id,
        document_owner_id=owner.id,
        details_json='{"title": "Secret Plan"}',
        previous_hash="0" * 64,
        event_hash="d" * 64,
    )
    db.session.add(audit)
    db.session.commit()

    db.session.delete(doc)
    db.session.commit()

    preserved = db.session.get(NandiniAuditLog, audit.id)
    assert preserved is not None
    assert preserved.document_id == doc.id
    assert preserved.document_owner_id == owner.id


def test_production_config_rejects_default_secrets(monkeypatch):
    """ProductionConfig must refuse startup if SECRET_KEY or DATABASE_URL is missing/default."""
    monkeypatch.setenv("SECRET_KEY", "dev-only-insecure-key-change-in-env")
    with pytest.raises(RuntimeError):
        ProductionConfig.validate_runtime()
