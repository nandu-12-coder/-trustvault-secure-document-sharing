"""Document sharing, recipient lookup, and permission management service."""

from sqlalchemy.exc import IntegrityError, SQLAlchemyError

from vault_app.extensions import db
from vault_app.models import NandiniDocument, NandiniDocumentShare, NandiniUser
from vault_app.models.user import utc_now
from vault_app.services.access_service import nandini_validate_access
from vault_app.services.audit_service import record_nandini_audit_event
from vault_app.services.auth_service import normalize_email

VALID_PERMISSIONS = {"view", "download"}


def search_shareable_users_by_email(
    query_email: str,
    exclude_user_id: str,
    limit: int = 10,
) -> list[dict[str, str]]:
    """Search active registered users by email fragment without exposing sensitive fields."""
    cleaned = normalize_email(query_email)
    if len(cleaned) < 2:
        return []

    matches = (
        NandiniUser.query.filter(
            NandiniUser.is_active.is_(True),
            NandiniUser.id != exclude_user_id,
            NandiniUser.email.ilike(f"%{cleaned}%"),
        )
        .order_by(NandiniUser.email.asc())
        .limit(limit)
        .all()
    )
    return [
        {"id": user.id, "full_name": user.full_name, "email": user.email}
        for user in matches
    ]


def list_shares_for_document(
    doc_id: str,
    owner: NandiniUser,
) -> tuple[NandiniDocument | None, list[NandiniDocumentShare], int]:
    """Return a document and its share records only if actor is the document owner."""
    document, _level, status = nandini_validate_access(doc_id, owner, required_action="manage")
    if document is None:
        return None, [], status

    shares = (
        NandiniDocumentShare.query.filter_by(document_id=document.id)
        .order_by(NandiniDocumentShare.created_at.desc())
        .all()
    )
    return document, shares, 200


def grant_document_share(
    doc_id: str,
    owner: NandiniUser,
    recipient_email: str,
    permission: str,
) -> tuple[NandiniDocumentShare | None, str | None, int]:
    """Grant view or download access to a specific registered colleague (owner-only)."""
    document = db.session.get(NandiniDocument, doc_id)
    if document is None:
        return None, "Document not found.", 404

    if document.owner_id != owner.id:
        return None, "Only the document owner can share this document.", 403

    clean_perm = (permission or "").strip().lower()
    if clean_perm not in VALID_PERMISSIONS:
        return None, "Permission must be either 'view' or 'download'.", 400

    clean_email = normalize_email(recipient_email)
    recipient = NandiniUser.query.filter_by(email=clean_email, is_active=True).first()
    if recipient is None:
        return None, "No active user found with that email address.", 404

    if recipient.id == owner.id:
        return None, "You cannot share a document with yourself.", 400

    existing = NandiniDocumentShare.query.filter_by(
        document_id=document.id,
        shared_with_user_id=recipient.id,
    ).first()

    if existing is not None:
        if existing.is_active:
            return (
                None,
                "This document is already actively shared with that user. Update their permission below instead.",
                409,
            )
        # Re-activate a previously revoked share cleanly
        existing.permission = clean_perm
        existing.is_active = True
        existing.revoked_at = None
        existing.granted_by_user_id = owner.id
        share = existing
    else:
        share = NandiniDocumentShare(
            document_id=document.id,
            shared_with_user_id=recipient.id,
            granted_by_user_id=owner.id,
            permission=clean_perm,
            is_active=True,
        )
        db.session.add(share)

    try:
        db.session.flush()
        record_nandini_audit_event(
            action="document_share",
            actor_id=owner.id,
            document_id=document.id,
            document_owner_id=document.owner_id,
            details={
                "recipient_id": recipient.id,
                "recipient_email": recipient.email,
                "permission": clean_perm,
            },
            auto_commit=False,
        )
        db.session.commit()
        return share, None, 200
    except IntegrityError:
        db.session.rollback()
        return None, "A share record already exists for this user and document.", 409
    except SQLAlchemyError:
        db.session.rollback()
        return None, "Unable to save share permission due to a database error.", 500


def update_share_permission(
    doc_id: str,
    share_id: str,
    owner: NandiniUser,
    new_permission: str,
) -> tuple[NandiniDocumentShare | None, str | None, int]:
    """Change an active share's permission between 'view' and 'download' (owner-only)."""
    document = db.session.get(NandiniDocument, doc_id)
    if document is None:
        return None, "Document not found.", 404

    if document.owner_id != owner.id:
        return None, "Only the document owner can modify sharing permissions.", 403

    clean_perm = (new_permission or "").strip().lower()
    if clean_perm not in VALID_PERMISSIONS:
        return None, "Permission must be either 'view' or 'download'.", 400

    share = NandiniDocumentShare.query.filter_by(
        id=share_id,
        document_id=document.id,
    ).first()
    if share is None:
        return None, "Share record not found for this document.", 404

    if not share.is_active:
        return None, "Cannot update permission on a revoked share.", 400

    old_permission = share.permission
    share.permission = clean_perm
    try:
        record_nandini_audit_event(
            action="permission_update",
            actor_id=owner.id,
            document_id=document.id,
            document_owner_id=document.owner_id,
            details={
                "recipient_id": share.shared_with_user_id,
                "old_permission": old_permission,
                "new_permission": clean_perm,
            },
            auto_commit=False,
        )
        db.session.commit()
        return share, None, 200
    except SQLAlchemyError:
        db.session.rollback()
        return None, "Unable to update permission due to a database error.", 500


def revoke_document_share(
    doc_id: str,
    share_id: str,
    actor: NandiniUser,
) -> tuple[NandiniDocumentShare | None, str | None, int]:
    """Immediately revoke a user's access to a document (owner or admin only, G2 & G4)."""
    document, _level, status = nandini_validate_access(doc_id, actor, required_action="revoke")
    if document is None:
        message = "Document not found." if status == 404 else "Only the document owner or an administrator can revoke access."
        return None, message, status

    share = NandiniDocumentShare.query.filter_by(
        id=share_id,
        document_id=document.id,
    ).first()
    if share is None:
        return None, "Share record not found for this document.", 404

    if not share.is_active:
        return None, "Access for this user is already revoked.", 400

    share.is_active = False
    share.revoked_at = utc_now()
    try:
        record_nandini_audit_event(
            action="share_revoked",
            actor_id=actor.id,
            document_id=document.id,
            document_owner_id=document.owner_id,
            details={
                "recipient_id": share.shared_with_user_id,
                "previous_permission": share.permission,
            },
            auto_commit=False,
        )
        db.session.commit()
        return share, None, 200
    except SQLAlchemyError:
        db.session.rollback()
        return None, "Unable to revoke access due to a database error.", 500
