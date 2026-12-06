"""Route blueprint package for TrustVault."""

from vault_app.routes.audit import audit_bp
from vault_app.routes.auth import auth_bp
from vault_app.routes.documents import docs_bp
from vault_app.routes.health import health_bp
from vault_app.routes.shares import shares_bp

__all__ = ["audit_bp", "auth_bp", "docs_bp", "health_bp", "shares_bp"]
