"""User account model for TrustVault."""

import uuid
from datetime import UTC, datetime

from sqlalchemy import CheckConstraint

from vault_app.extensions import db


def utc_now() -> datetime:
    """Return current UTC timestamp with timezone awareness."""
    return datetime.now(UTC)


def ensure_utc(dt: datetime | None) -> datetime | None:
    """Normalize naive datetimes (e.g., from SQLite) to UTC-aware datetimes."""
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


class NandiniUser(db.Model):
    """Represents a registered TrustVault user account."""

    __tablename__ = "users"
    __table_args__ = (
        CheckConstraint("role IN ('user', 'admin')", name="ck_users_valid_role"),
    )

    id = db.Column(db.String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    full_name = db.Column(db.String(120), nullable=False)
    email = db.Column(db.String(255), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(20), nullable=False, default="user")
    is_active = db.Column(db.Boolean, nullable=False, default=True)
    failed_login_attempts = db.Column(db.Integer, nullable=False, default=0)
    locked_until = db.Column(db.DateTime(timezone=True), nullable=True)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utc_now)
    updated_at = db.Column(
        db.DateTime(timezone=True),
        nullable=False,
        default=utc_now,
        onupdate=utc_now,
    )

    owned_documents = db.relationship(
        "NandiniDocument",
        back_populates="owner",
        cascade="all, delete-orphan",
        lazy="dynamic",
    )
    shared_with_me = db.relationship(
        "NandiniDocumentShare",
        foreign_keys="NandiniDocumentShare.shared_with_user_id",
        back_populates="recipient",
        cascade="all, delete-orphan",
        lazy="dynamic",
    )
    shares_granted = db.relationship(
        "NandiniDocumentShare",
        foreign_keys="NandiniDocumentShare.granted_by_user_id",
        back_populates="granter",
        lazy="dynamic",
    )
    audit_events = db.relationship(
        "NandiniAuditLog",
        back_populates="actor",
        lazy="dynamic",
    )

    @property
    def is_authenticated(self) -> bool:
        """Flask-Login compatibility: persisted user instances are authenticated."""
        return True

    @property
    def is_anonymous(self) -> bool:
        """Flask-Login compatibility: registered users are never anonymous."""
        return False

    def get_id(self) -> str:
        """Return the string UUID primary key for Flask-Login session storage."""
        return str(self.id)

    def __repr__(self) -> str:
        return f"<NandiniUser id={self.id} email={self.email} role={self.role}>"
