"""Append-only, hash-chained audit trail model for TrustVault."""

import uuid

from vault_app.extensions import db
from vault_app.models.user import utc_now


class NandiniAuditLog(db.Model):
    """Stores tamper-evident security audit events.

    Note: document_id is intentionally not a cascading foreign key so that
    deleting a document preserves all historical audit events and keeps the
    hash chain intact without gaps.
    """

    __tablename__ = "audit_logs"

    id = db.Column(db.String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    sequence_number = db.Column(db.Integer, unique=True, nullable=False, index=True)
    actor_id = db.Column(
        db.String(36),
        db.ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    action = db.Column(db.String(50), nullable=False, index=True)
    document_id = db.Column(db.String(36), nullable=True, index=True)
    document_owner_id = db.Column(db.String(36), nullable=True, index=True)
    details_json = db.Column(db.Text, nullable=False, default="{}")
    ip_address = db.Column(db.String(45), nullable=True)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utc_now)
    previous_hash = db.Column(db.String(64), nullable=False)
    event_hash = db.Column(db.String(64), unique=True, nullable=False)

    actor = db.relationship("NandiniUser", back_populates="audit_events")

    def __repr__(self) -> str:
        return (
            f"<NandiniAuditLog seq={self.sequence_number} action={self.action} "
            f"actor_id={self.actor_id} document_id={self.document_id}>"
        )
