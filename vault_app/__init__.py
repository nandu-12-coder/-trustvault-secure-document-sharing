"""Application factory for TrustVault (developed by Gunji Nandini)."""

import hashlib
import os
import time
from pathlib import Path

from dotenv import load_dotenv
from flask import Flask, jsonify, redirect, render_template, request, session, url_for
from flask_login import current_user, logout_user, user_loaded_from_cookie
from flask_wtf.csrf import CSRFError
from werkzeug.middleware.proxy_fix import ProxyFix

from vault_app.config import CONFIG_MAP, ProductionConfig
from vault_app.extensions import csrf, db, limiter, login_manager, migrate


def create_nandini_vault_app(config_name: str | None = None, config_overrides: dict | None = None) -> Flask:
    """Create and configure the TrustVault Flask application instance.

    Args:
        config_name: Environment key ('development', 'testing', 'production').
        config_overrides: Optional dictionary to override configuration values in tests.
    """
    load_dotenv()

    resolved_env = config_name or os.environ.get("FLASK_ENV", "development")
    config_cls = CONFIG_MAP.get(resolved_env, CONFIG_MAP["development"])

    app = Flask(
        __name__,
        template_folder="templates",
        static_folder="static",
    )
    app.config.from_object(config_cls)

    if config_overrides:
        app.config.update(config_overrides)

    if resolved_env == "production" and not config_overrides:
        ProductionConfig.validate_runtime()
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)  # type: ignore[method-assign]

    # Ensure private storage directory exists outside static/
    Path(app.config["TRUSTVAULT_STORAGE_DIR"]).mkdir(parents=True, exist_ok=True)

    # Initialize extensions
    db.init_app(app)

    # Enforce foreign-key constraints when running SQLite in isolated tests
    if app.config.get("SQLALCHEMY_DATABASE_URI", "").startswith("sqlite"):
        from sqlalchemy import event

        with app.app_context():
            @event.listens_for(db.engine, "connect")
            def _enable_sqlite_fk(dbapi_connection, _connection_record):
                cursor = dbapi_connection.cursor()
                cursor.execute("PRAGMA foreign_keys=ON")
                cursor.close()

    # Import models so Flask-Migrate / Alembic detects all metadata tables
    from vault_app import models  # noqa: F401
    from vault_app.models import NandiniUser

    migrate.init_app(app, db)
    csrf.init_app(app)
    limiter.init_app(app)

    login_manager.init_app(app)
    login_manager.login_view = "auth.login"
    login_manager.login_message = "Please sign in to access TrustVault."
    login_manager.login_message_category = "warning"
    login_manager.session_protection = "strong"

    @login_manager.user_loader
    def load_nandini_user(user_id: str) -> NandiniUser | None:
        return db.session.get(NandiniUser, user_id)

    @login_manager.unauthorized_handler
    def handle_unauthorized():
        if request.path.startswith("/api/"):
            return jsonify({"error": "Authentication required."}), 401
        return redirect(url_for("auth.login", next=request.full_path.rstrip("?")))

    @user_loaded_from_cookie.connect_via(app)
    def bind_remembered_session(_sender, user):
        """Bind User-Agent and idle timeout when a session is restored from remember_token."""
        if user is not None:
            session.permanent = True
            ua = request.headers.get("User-Agent", "")
            session["tv_ua_hash"] = hashlib.sha256(ua.encode("utf-8")).hexdigest()
            session["tv_last_seen"] = time.time()

    @app.before_request
    def enforce_session_binding_and_timeout():
        """Enforce User-Agent binding and idle timeout even when permanent cookies are active."""
        if not current_user.is_authenticated:
            return

        expected_ua_hash = session.get("tv_ua_hash")
        current_ua_hash = hashlib.sha256(
            request.headers.get("User-Agent", "").encode("utf-8")
        ).hexdigest()
        if expected_ua_hash and expected_ua_hash != current_ua_hash:
            logout_user()
            session.clear()
            return

        last_seen = session.get("tv_last_seen")
        max_idle_seconds = app.config["PERMANENT_SESSION_LIFETIME"].total_seconds()
        now_ts = time.time()
        if last_seen is not None and (now_ts - float(last_seen)) > max_idle_seconds:
            logout_user()
            session.clear()
            return

        session["tv_last_seen"] = now_ts

    @app.after_request
    def set_security_headers(response):
        """Attach baseline browser security headers across all TrustVault responses."""
        response.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        return response

    @app.errorhandler(CSRFError)
    def handle_csrf_error(error):
        return (
            render_template(
                "errors/error.html",
                status_code=400,
                title="Security Verification Failed",
                message="Your form security token was missing or expired. Please try again.",
            ),
            400,
        )

    @app.errorhandler(403)
    def handle_forbidden_error(_error):
        return (
            render_template(
                "errors/error.html",
                status_code=403,
                title="Access Denied",
                message="You are not authorized to access or modify this resource.",
            ),
            403,
        )

    @app.errorhandler(404)
    def handle_not_found_error(_error):
        return (
            render_template(
                "errors/error.html",
                status_code=404,
                title="Resource Not Found",
                message="The requested document or page could not be found.",
            ),
            404,
        )

    @app.errorhandler(413)
    def handle_payload_too_large(_error):
        max_mb = app.config.get("MAX_UPLOAD_MB", 16)
        return (
            render_template(
                "errors/error.html",
                status_code=413,
                title="File Too Large",
                message=f"Uploaded file exceeds the {max_mb} MB size limit.",
            ),
            413,
        )

    @app.errorhandler(429)
    def handle_rate_limit_error(error):
        return (
            render_template(
                "errors/error.html",
                status_code=429,
                title="Too Many Requests",
                message="Too many attempts detected. Please wait a moment before trying again.",
            ),
            429,
        )

    # Register blueprints
    from vault_app.routes import audit_bp, auth_bp, docs_bp, health_bp, shares_bp

    app.register_blueprint(health_bp)
    app.register_blueprint(auth_bp)
    app.register_blueprint(docs_bp)
    app.register_blueprint(shares_bp)
    app.register_blueprint(audit_bp)

    return app
