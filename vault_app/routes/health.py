"""Landing page and database health check routes for TrustVault."""

from flask import Blueprint, current_app, jsonify, render_template
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError

from vault_app.extensions import db

health_bp = Blueprint("health", __name__)


@health_bp.get("/")
def index():
    """Render the TrustVault public landing page."""
    return render_template("landing.html"), 200


@health_bp.get("/health")
def health_check():
    """Verify database connectivity without exposing sensitive connection details."""
    try:
        db.session.execute(text("SELECT 1"))
        db_status = "connected"
        http_status = 200
    except SQLAlchemyError:
        db_status = "unavailable"
        http_status = 503

    return jsonify(
        {
            "application": current_app.config["APP_NAME"],
            "database": db_status,
        }
    ), http_status
