"""Document sharing and permission model for TrustVault."""

import uuid

from sqlalchemy import CheckConstraint, UniqueConstraint

from vault_app.extensions import db
from vault_app.models.user import utc_now


class NandiniDocumentShare(db.Model):
    """Links a document to a specific recipient user with view or download permission."""

    __tablename__ = "document_shares"
    __table_args__ = (
        UniqueConstraint("document_id", "shared_with_user_id", name="uq_document_recipient"),
        CheckConstraint(
            "permission IN ('view', 'download')",
            name="ck_document_shares_valid_permission",
        ),
        CheckConstraint(
            "shared_with_user_id <> granted_by_user_id",
            name="ck_document_shares_no_self_share",
        ),
    )

    id = db.Column(db.String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    document_id = db.Column(
        db.String(36),
        db.ForeignKey("documents.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    shared_with_user_id = db.Column(
        db.String(36),
        db.ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    granted_by_user_id = db.Column(
        db.String(36),
        db.ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
    )
    permission = db.Column(db.String(20), nullable=False)
    is_active = db.Column(db.Boolean, nullable=False, default=True, index=True)
    revoked_at = db.Column(db.DateTime(timezone=True), nullable=True)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utc_now)
    updated_at = db.Column(
        db.DateTime(timezone=True),
        nullable=False,
        default=utc_now,
        onupdate=utc_now,
    )

    document = db.relationship("NandiniDocument", back_populates="shares")
    recipient = db.relationship(
        "NandiniUser",
        foreign_keys=[shared_with_user_id],
        back_populates="shared_with_me",
    )
    granter = db.relationship(
        "NandiniUser",
        foreign_keys=[granted_by_user_id],
        back_populates="shares_granted",
    )

    def __repr__(self) -> str:
        return (
            f"<NandiniDocumentShare id={self.id} doc={self.document_id} "
            f"user={self.shared_with_user_id} permission={self.permission} active={self.is_active}>"
        )
