"""Authentication and password security service for TrustVault."""

from datetime import timedelta

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from flask import current_app
from sqlalchemy.exc import IntegrityError

from vault_app.extensions import db
from vault_app.models.user import NandiniUser, ensure_utc, utc_now
from vault_app.services.audit_service import record_nandini_audit_event

# Argon2id is the default in argon2-cffi (Type.ID) with strong memory/time cost.
_argon2_hasher = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=4)

# Precomputed dummy Argon2id hash used to equalize verification timing on unknown emails.
_DUMMY_HASH = _argon2_hasher.hash("TrustVault-Constant-Time-Dummy-Check-2026!")


def normalize_email(raw_email: str) -> str:
    """Normalize email addresses consistently for lookup and uniqueness."""
    return (raw_email or "").strip().lower()


def nandini_hash_password(plain_password: str) -> str:
    """Hash a plain-text password using Argon2id."""
    if not plain_password:
        raise ValueError("Password cannot be empty.")
    return _argon2_hasher.hash(plain_password)


def nandini_verify_password(stored_hash: str, plain_password: str) -> bool:
    """Verify a plain-text password against an Argon2id hash safely."""
    if not stored_hash or not plain_password:
        return False
    try:
        return _argon2_hasher.verify(stored_hash, plain_password)
    except (VerifyMismatchError, InvalidHashError, VerificationError):
        return False


def register_nandini_user(
    full_name: str,
    email: str,
    password: str,
) -> tuple[NandiniUser | None, str | None]:
    """Create a new standard user account with Argon2id password hashing.

    Returns:
        (user, None) on success, or (None, error_message) on failure.
    """
    clean_name = (full_name or "").strip()
    clean_email = normalize_email(email)

    if len(clean_name) < 2:
        return None, "Full name must be at least 2 characters."

    if NandiniUser.query.filter_by(email=clean_email).first() is not None:
        return None, "An account with this email address already exists."

    user = NandiniUser(
        full_name=clean_name,
        email=clean_email,
        password_hash=nandini_hash_password(password),
        role="user",  # Never trust client-supplied role during registration
        is_active=True,
    )
    try:
        db.session.add(user)
        db.session.commit()
        return user, None
    except IntegrityError:
        db.session.rollback()
        return None, "An account with this email address already exists."


def authenticate_nandini_user(
    email: str,
    password: str,
) -> tuple[NandiniUser | None, str | None]:
    """Authenticate user credentials with Argon2id verification and lockout checks.

    Returns:
        (user, None) when valid, or (None, error_message) when rejected.
    """
    clean_email = normalize_email(email)
    user = NandiniUser.query.filter_by(email=clean_email).first()

    if user is None:
        nandini_verify_password(_DUMMY_HASH, password or "")
        record_nandini_audit_event(
            action="login_failed",
            actor_id=None,
            details={"email_attempted": clean_email, "reason": "unknown_email"},
            auto_commit=True,
        )
        return None, "Invalid email or password."

    if not user.is_active:
        record_nandini_audit_event(
            action="login_failed",
            actor_id=user.id,
            details={"reason": "inactive_account"},
            auto_commit=True,
        )
        return None, "This account has been deactivated."

    now = utc_now()
    locked_until = ensure_utc(user.locked_until)
    if locked_until is not None and locked_until > now:
        record_nandini_audit_event(
            action="login_failed",
            actor_id=user.id,
            details={"reason": "account_locked"},
            auto_commit=True,
        )
        return (
            None,
            "Account temporarily locked due to repeated failed login attempts. Please try again later.",
        )

    # Clear expired lockout window before evaluating this attempt
    if locked_until is not None and locked_until <= now:
        user.failed_login_attempts = 0
        user.locked_until = None

    if not nandini_verify_password(user.password_hash, password):
        max_attempts = current_app.config.get("MAX_FAILED_LOGIN_ATTEMPTS", 5)
        lockout_minutes = current_app.config.get("ACCOUNT_LOCKOUT_MINUTES", 15)

        user.failed_login_attempts += 1
        if user.failed_login_attempts >= max_attempts:
            user.locked_until = now + timedelta(minutes=lockout_minutes)
            record_nandini_audit_event(
                action="account_locked",
                actor_id=user.id,
                details={"failed_attempts": user.failed_login_attempts},
                auto_commit=False,
            )
            db.session.commit()
            return (
                None,
                "Account temporarily locked due to repeated failed login attempts. Please try again later.",
            )

        record_nandini_audit_event(
            action="login_failed",
            actor_id=user.id,
            details={"failed_attempts": user.failed_login_attempts},
            auto_commit=False,
        )
        db.session.commit()
        return None, "Invalid email or password."

    # Successful authentication: reset lockout counters and transparently rehash if parameters changed
    user.failed_login_attempts = 0
    user.locked_until = None
    if _argon2_hasher.check_needs_rehash(user.password_hash):
        user.password_hash = nandini_hash_password(password)

    record_nandini_audit_event(
        action="login_success",
        actor_id=user.id,
        details={"email": user.email},
        auto_commit=False,
    )
    db.session.commit()
    return user, None


def change_nandini_password(
    user: NandiniUser,
    current_password: str,
    new_password: str,
) -> tuple[bool, str | None]:
    """Verify current password, update Argon2id hash, and audit password change."""
    if not nandini_verify_password(user.password_hash, current_password):
        return False, "Current password is incorrect."

    if current_password == new_password:
        return False, "New password must differ from your current password."

    user.password_hash = nandini_hash_password(new_password)
    record_nandini_audit_event(
        action="password_changed",
        actor_id=user.id,
        details={"email": user.email},
        auto_commit=False,
    )
    db.session.commit()
    return True, None
