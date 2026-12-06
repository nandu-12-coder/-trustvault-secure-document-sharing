"""Configuration classes for the TrustVault secure document-sharing application."""

import base64
import hashlib
import os
from datetime import timedelta
from pathlib import Path
from typing import ClassVar

BASE_DIR = Path(__file__).resolve().parent.parent


def _derive_dev_fernet_key(secret_key: str) -> str:
    """Derive a deterministic Fernet key from SECRET_KEY for local dev/testing only."""
    digest = hashlib.sha256(f"trustvault-fernet:{secret_key}".encode()).digest()
    return base64.urlsafe_b64encode(digest).decode("ascii")


def normalize_database_url(raw_url: str | None) -> str | None:
    """Normalize postgres:// scheme to postgresql:// required by SQLAlchemy 2.x."""
    if not raw_url:
        return raw_url
    if raw_url.startswith("postgres://"):
        return raw_url.replace("postgres://", "postgresql://", 1)
    return raw_url


class BaseConfig:
    """Shared baseline configuration across all TrustVault environments."""

    APP_NAME = "TrustVault"
    OWNER_CREDIT = "Gunji Nandini"

    SECRET_KEY = os.environ.get("SECRET_KEY") or "dev-only-insecure-key-change-in-env"
    TRUSTVAULT_ENCRYPTION_KEY = os.environ.get("TRUSTVAULT_ENCRYPTION_KEY") or _derive_dev_fernet_key(
        SECRET_KEY
    )
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    SQLALCHEMY_ENGINE_OPTIONS: ClassVar[dict[str, object]] = {
        "pool_pre_ping": True,
    }

    # Private document storage sits outside vault_app/static so files are never
    # directly addressable via static file serving.
    TRUSTVAULT_STORAGE_DIR = str(
        Path(os.environ.get("TRUSTVAULT_STORAGE_DIR", BASE_DIR / "private_storage")).resolve()
    )
    MAX_UPLOAD_MB = int(os.environ.get("TRUSTVAULT_MAX_UPLOAD_MB", "16"))
    MAX_CONTENT_LENGTH = MAX_UPLOAD_MB * 1024 * 1024

    # Hardened cookie and session defaults
    PERMANENT_SESSION_LIFETIME = timedelta(minutes=30)
    SESSION_REFRESH_EACH_REQUEST = True
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = False
    REMEMBER_COOKIE_DURATION = timedelta(days=7)
    REMEMBER_COOKIE_HTTPONLY = True
    REMEMBER_COOKIE_SAMESITE = "Lax"
    REMEMBER_COOKIE_SECURE = False

    # Rate limiting & account lockout protection
    RATELIMIT_ENABLED = True
    RATELIMIT_STORAGE_URI = os.environ.get("RATELIMIT_STORAGE_URI", "memory://")
    RATELIMIT_HEADERS_ENABLED = True
    MAX_FAILED_LOGIN_ATTEMPTS = int(os.environ.get("MAX_FAILED_LOGIN_ATTEMPTS", "5"))
    ACCOUNT_LOCKOUT_MINUTES = int(os.environ.get("ACCOUNT_LOCKOUT_MINUTES", "15"))


class DevelopmentConfig(BaseConfig):
    """Local development configuration targeting PostgreSQL."""

    DEBUG = True
    SQLALCHEMY_DATABASE_URI = normalize_database_url(
        os.environ.get("DATABASE_URL")
        or "postgresql://postgres:postgres@localhost:5432/trustvault_db"
    )


class TestingConfig(BaseConfig):
    """Isolated test configuration for automated Pytest verification."""

    TESTING = True
    WTF_CSRF_ENABLED = True
    SQLALCHEMY_DATABASE_URI = normalize_database_url(
        os.environ.get("TEST_DATABASE_URL") or "sqlite:///:memory:"
    )


class ProductionConfig(BaseConfig):
    """Hardened production configuration requiring explicit secrets and PostgreSQL."""

    DEBUG = False
    SESSION_COOKIE_SECURE = True
    REMEMBER_COOKIE_SECURE = True
    SQLALCHEMY_DATABASE_URI = normalize_database_url(os.environ.get("DATABASE_URL"))

    @classmethod
    def validate_runtime(cls) -> None:
        """Fail fast if mandatory production secrets or database URI are missing."""
        secret = os.environ.get("SECRET_KEY")
        if not secret or secret.startswith(("dev-only-", "replace-with-")):
            raise RuntimeError("Production requires a strong SECRET_KEY environment variable.")
        enc_key = os.environ.get("TRUSTVAULT_ENCRYPTION_KEY")
        if not enc_key or enc_key.startswith("replace-with-"):
            raise RuntimeError(
                "Production requires a valid TRUSTVAULT_ENCRYPTION_KEY environment variable."
            )
        if not cls.SQLALCHEMY_DATABASE_URI:
            raise RuntimeError("Production requires a PostgreSQL DATABASE_URL environment variable.")


CONFIG_MAP = {
    "development": DevelopmentConfig,
    "testing": TestingConfig,
    "production": ProductionConfig,
}
