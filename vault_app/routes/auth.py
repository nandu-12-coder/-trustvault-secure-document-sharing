"""Authentication and session routes for TrustVault."""

import hashlib
import time
from urllib.parse import urlsplit

from flask import Blueprint, flash, redirect, render_template, request, session, url_for
from flask_login import current_user, login_required, login_user, logout_user
from sqlalchemy import or_

from vault_app.extensions import limiter
from vault_app.forms.auth_forms import (
    NandiniChangePasswordForm,
    NandiniLoginForm,
    NandiniRegistrationForm,
)
from vault_app.models import NandiniAuditLog, NandiniDocument, NandiniDocumentShare
from vault_app.services.auth_service import (
    authenticate_nandini_user,
    change_nandini_password,
    register_nandini_user,
)

auth_bp = Blueprint("auth", __name__)


def _is_safe_redirect_url(target: str | None) -> bool:
    """Allow only local relative paths for post-login redirects (prevents open redirects)."""
    if not target:
        return False
    if target.startswith(("//", "\\")):
        return False
    parsed = urlsplit(target)
    return parsed.scheme == "" and parsed.netloc == "" and target.startswith("/")


@auth_bp.route("/register", methods=["GET", "POST"])
@limiter.limit("10 per minute", methods=["POST"])
def register():
    """Register a new standard TrustVault user account."""
    if current_user.is_authenticated:
        return redirect(url_for("auth.dashboard"))

    form = NandiniRegistrationForm()
    if form.validate_on_submit():
        user, error = register_nandini_user(
            full_name=form.full_name.data,
            email=form.email.data,
            password=form.password.data,
        )
        if error:
            flash(error, "danger")
        elif user is not None:
            flash("Account created successfully. Please sign in.", "success")
            return redirect(url_for("auth.login"))

    return render_template("auth/register.html", form=form)


@auth_bp.route("/login", methods=["GET", "POST"])
@limiter.limit("10 per minute", methods=["POST"])
def login():
    """Authenticate an existing user and create a hardened server-side session."""
    if current_user.is_authenticated:
        return redirect(url_for("auth.dashboard"))

    form = NandiniLoginForm()
    if form.validate_on_submit():
        user, error = authenticate_nandini_user(
            email=form.email.data,
            password=form.password.data,
        )
        if error:
            flash(error, "danger")
        elif user is not None:
            # Regenerate session state before authenticating to block session fixation.
            session.clear()
            remember_selected = bool(form.remember_me.data)
            login_user(user, remember=remember_selected)
            session.permanent = True
            ua = request.headers.get("User-Agent", "")
            session["tv_ua_hash"] = hashlib.sha256(ua.encode("utf-8")).hexdigest()
            session["tv_last_seen"] = time.time()

            next_target = request.args.get("next")
            if _is_safe_redirect_url(next_target):
                return redirect(next_target)
            return redirect(url_for("auth.dashboard"))

    return render_template("auth/login.html", form=form)


@auth_bp.post("/logout")
@login_required
def logout():
    """Terminate the current authenticated session via CSRF-protected POST."""
    logout_user()
    session.clear()
    flash("You have been signed out securely.", "info")
    return redirect(url_for("auth.login"))


@auth_bp.get("/dashboard")
@login_required
def dashboard():
    """Protected dashboard displaying user document summary, access status, and recent activity."""
    owned_count = NandiniDocument.query.filter_by(owner_id=current_user.id).count()
    shared_with_me_count = NandiniDocumentShare.query.filter_by(
        shared_with_user_id=current_user.id,
        is_active=True,
    ).count()
    active_outgoing_shares = NandiniDocumentShare.query.filter_by(
        granted_by_user_id=current_user.id,
        is_active=True,
    ).count()
    recent_uploads = (
        NandiniDocument.query.filter_by(owner_id=current_user.id)
        .order_by(NandiniDocument.created_at.desc())
        .limit(5)
        .all()
    )
    recent_activities = (
        NandiniAuditLog.query.filter(
            or_(
                NandiniAuditLog.document_owner_id == current_user.id,
                NandiniAuditLog.actor_id == current_user.id,
            )
        )
        .order_by(NandiniAuditLog.sequence_number.desc())
        .limit(6)
        .all()
    )
    return render_template(
        "dashboard.html",
        owned_count=owned_count,
        shared_with_me_count=shared_with_me_count,
        active_outgoing_shares=active_outgoing_shares,
        recent_uploads=recent_uploads,
        recent_activities=recent_activities,
    )


@auth_bp.route("/profile", methods=["GET", "POST"])
@login_required
def profile():
    """Display authenticated user profile and handle Argon2id password updates."""
    form = NandiniChangePasswordForm()
    if form.validate_on_submit():
        ok, error = change_nandini_password(
            user=current_user,
            current_password=form.current_password.data,
            new_password=form.new_password.data,
        )
        if error:
            flash(error, "danger")
        elif ok:
            flash("Your password has been updated securely.", "success")
            return redirect(url_for("auth.profile"))

    owned_count = NandiniDocument.query.filter_by(owner_id=current_user.id).count()
    shared_count = NandiniDocumentShare.query.filter_by(
        shared_with_user_id=current_user.id,
        is_active=True,
    ).count()
    return render_template(
        "profile.html",
        form=form,
        owned_count=owned_count,
        shared_count=shared_count,
    )
