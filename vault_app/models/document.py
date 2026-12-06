"""Document metadata model for TrustVault."""

import uuid

from sqlalchemy import CheckConstraint

from vault_app.extensions import db
from vault_app.models.user import utc_now


class NandiniDocument(db.Model):
    """Represents a confidential uploaded file stored privately outside static/."""

    __tablename__ = "documents"
    __table_args__ = (
        CheckConstraint("file_size > 0", name="ck_documents_positive_size"),
    )

    id = db.Column(db.String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    owner_id = db.Column(
        db.String(36),
        db.ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    title = db.Column(db.String(200), nullable=False)
    original_filename = db.Column(db.String(255), nullable=False)
    storage_key = db.Column(db.String(128), unique=True, nullable=False)
    mime_type = db.Column(db.String(127), nullable=False)
    file_size = db.Column(db.BigInteger, nullable=False)
    sha256_checksum = db.Column(db.String(64), nullable=False)
    is_encrypted = db.Column(db.Boolean, nullable=False, default=True)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utc_now)
    updated_at = db.Column(
        db.DateTime(timezone=True),
        nullable=False,
        default=utc_now,
        onupdate=utc_now,
    )

    owner = db.relationship("NandiniUser", back_populates="owned_documents")
    shares = db.relationship(
        "NandiniDocumentShare",
        back_populates="document",
        cascade="all, delete-orphan",
        lazy="dynamic",
    )

    def __repr__(self) -> str:
        return f"<NandiniDocument id={self.id} title={self.title!r} owner_id={self.owner_id}>"
