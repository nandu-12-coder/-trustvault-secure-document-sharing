"""Centralized server-side authorization guard for TrustVault (G1, G2, G3, G4)."""

from vault_app.extensions import db
from vault_app.models import NandiniDocument, NandiniDocumentShare, NandiniUser


def nandini_validate_access(
    doc_id: str,
    user: NandiniUser | None,
    required_action: str = "view",
) -> tuple[NandiniDocument | None, str | None, int]:
    """Enforce live database authorization on every document request.

    Never caches permissions so revocation takes effect immediately (G2).

    Args:
        doc_id: UUID of the target document.
        user: Authenticated user attempting access.
        required_action: One of 'view', 'download', 'manage', or 'revoke'.

    Returns:
        (document, effective_level, http_status)
        effective_level is 'owner', 'view', 'download', or 'admin_revoke' when allowed.
    """
    if user is None or not getattr(user, "is_authenticated", False) or not user.is_active:
        return None, None, 403

    document = db.session.get(NandiniDocument, doc_id)
    if document is None:
        return None, None, 404

    if document.owner_id == user.id:
        return document, "owner", 200

    # Owner-only management (e.g., sharing, updating permissions)
    if required_action == "manage":
        return None, None, 403

    # G4: Only owner or authorized admin can revoke or delete
    if required_action == "revoke":
        if user.role == "admin":
            return document, "admin_revoke", 200
        return None, None, 403

    # Live DB check for active share (no cached permission state)
    active_share = NandiniDocumentShare.query.filter_by(
        document_id=document.id,
        shared_with_user_id=user.id,
        is_active=True,
    ).first()
    if active_share is None:
        return None, None, 403

    if required_action == "download" and active_share.permission != "download":
        return None, active_share.permission, 403

    if required_action in {"view", "download"}:
        return document, active_share.permission, 200

    return None, None, 403
