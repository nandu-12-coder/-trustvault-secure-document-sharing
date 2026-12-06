"""Document upload, listing, authorization check, and deletion service."""

from flask import current_app
from sqlalchemy.exc import SQLAlchemyError
from werkzeug.datastructures import FileStorage

from vault_app.extensions import db
from vault_app.models import NandiniDocument, NandiniDocumentShare, NandiniUser
from vault_app.services.access_service import nandini_validate_access
from vault_app.services.audit_service import record_nandini_audit_event
from vault_app.services.file_validation_service import nandini_validate_upload
from vault_app.services.storage_service import (
    encrypt_and_store_file,
    remove_stored_file,
)


def upload_nandini_document(
    owner: NandiniUser,
    title: str,
    file_storage: FileStorage | None,
) -> tuple[NandiniDocument | None, str | None]:
    """Validate, encrypt at rest, store privately, and persist document metadata."""
    clean_title = (title or "").strip()
    if len(clean_title) < 2:
        return None, "Document title must be at least 2 characters."

    if file_storage is None:
        return None, "Please select a document file to upload."

    max_bytes = current_app.config["MAX_CONTENT_LENGTH"]
    raw_bytes = file_storage.read()
    safe_name, canonical_mime, err = nandini_validate_upload(
        raw_filename=file_storage.filename,
        declared_mime=file_storage.mimetype,
        raw_bytes=raw_bytes,
        max_bytes=max_bytes,
    )
    if err or safe_name is None or canonical_mime is None:
        return None, err

    storage_key, sha256_hex = encrypt_and_store_file(raw_bytes)
    document = NandiniDocument(
        owner_id=owner.id,
        title=clean_title,
        original_filename=safe_name,
        storage_key=storage_key,
        mime_type=canonical_mime,
        file_size=len(raw_bytes),
        sha256_checksum=sha256_hex,
        is_encrypted=True,
    )
    try:
        db.session.add(document)
        db.session.flush()
        record_nandini_audit_event(
            action="document_upload",
            actor_id=owner.id,
            document_id=document.id,
            document_owner_id=owner.id,
            details={
                "title": document.title,
                "filename": document.original_filename,
                "sha256": document.sha256_checksum,
            },
            auto_commit=False,
        )
        db.session.commit()
        return document, None
    except SQLAlchemyError:
        db.session.rollback()
        remove_stored_file(storage_key)
        return None, "Could not save document metadata due to a database error."


def list_owned_documents(user_id: str, page: int = 1, per_page: int = 10):
    """Return paginated documents owned by the given user, newest first."""
    return (
        NandiniDocument.query.filter_by(owner_id=user_id)
        .order_by(NandiniDocument.created_at.desc())
        .paginate(page=page, per_page=per_page, error_out=False)
    )


def list_shared_documents_for_user(user_id: str, page: int = 1, per_page: int = 10):
    """Return paginated active document shares granted to the given user."""
    return (
        NandiniDocumentShare.query.filter_by(shared_with_user_id=user_id, is_active=True)
        .join(NandiniDocument, NandiniDocumentShare.document_id == NandiniDocument.id)
        .order_by(NandiniDocumentShare.created_at.desc())
        .paginate(page=page, per_page=per_page, error_out=False)
    )


def get_authorized_document_details(
    doc_id: str,
    user: NandiniUser,
) -> tuple[NandiniDocument | None, str | None, int]:
    """Fetch document details using centralized server-side authorization."""
    return nandini_validate_access(doc_id, user, required_action="view")


def delete_nandini_document(doc_id: str, actor: NandiniUser) -> tuple[bool, str | None, int]:
    """Delete a document only when requested by its owner or an admin (G4)."""
    document = db.session.get(NandiniDocument, doc_id)
    if document is None:
        return False, "Document not found.", 404

    if document.owner_id != actor.id and actor.role != "admin":
        record_nandini_audit_event(
            action="unauthorized_access",
            actor_id=actor.id,
            document_id=document.id,
            document_owner_id=document.owner_id,
            details={"endpoint": "delete"},
            auto_commit=True,
        )
        return False, "Only the document owner or an administrator can delete this document.", 403

    storage_key = document.storage_key
    doc_id_val = document.id
    owner_id_val = document.owner_id
    doc_title = document.title
    try:
        db.session.delete(document)
        record_nandini_audit_event(
            action="document_delete",
            actor_id=actor.id,
            document_id=doc_id_val,
            document_owner_id=owner_id_val,
            details={"title": doc_title},
            auto_commit=False,
        )
        db.session.commit()
    except SQLAlchemyError:
        db.session.rollback()
        return False, "Failed to delete document due to a database error.", 500

    remove_stored_file(storage_key)
    return True, None, 200
