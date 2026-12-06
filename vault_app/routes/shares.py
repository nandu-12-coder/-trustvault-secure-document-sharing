"""Owner-only document sharing, permission update, and user search routes."""

from flask import (
    Blueprint,
    abort,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    url_for,
)
from flask_login import current_user, login_required

from vault_app.forms.share_forms import (
    NandiniShareDocumentForm,
    NandiniUpdatePermissionForm,
)
from vault_app.services.audit_service import record_nandini_audit_event
from vault_app.services.share_service import (
    grant_document_share,
    list_shares_for_document,
    revoke_document_share,
    search_shareable_users_by_email,
    update_share_permission,
)

shares_bp = Blueprint("shares", __name__)


@shares_bp.get("/api/users/search")
@login_required
def search_users():
    """Search active registered users by email fragment for sharing autocomplete."""
    query = request.args.get("q", "")
    results = search_shareable_users_by_email(query, exclude_user_id=current_user.id)
    return jsonify({"users": results}), 200


@shares_bp.route("/documents/<doc_id>/share", methods=["GET", "POST"])
@login_required
def manage_shares(doc_id: str):
    """Display and grant sharing permissions for a document (owner-only)."""
    document, shares, status = list_shares_for_document(doc_id, current_user)
    if document is None:
        if status == 403:
            record_nandini_audit_event(
                action="unauthorized_access",
                actor_id=current_user.id,
                document_id=doc_id,
                details={"endpoint": "manage_shares"},
                auto_commit=True,
            )
        abort(status)

    form = NandiniShareDocumentForm()
    update_form = NandiniUpdatePermissionForm()
    response_status = 200

    if form.validate_on_submit():
        share, error, op_status = grant_document_share(
            doc_id=doc_id,
            owner=current_user,
            recipient_email=form.recipient_email.data,
            permission=form.permission.data,
        )
        if error:
            flash(error, "danger")
            response_status = op_status
        elif share is not None:
            flash(
                f"Access ({share.permission}) granted to {share.recipient.email}.",
                "success",
            )
            return redirect(url_for("shares.manage_shares", doc_id=doc_id))

    return (
        render_template(
            "documents/share.html",
            document=document,
            shares=shares,
            form=form,
            update_form=update_form,
        ),
        response_status,
    )


@shares_bp.post("/documents/<doc_id>/shares/<share_id>/permission")
@login_required
def change_permission(doc_id: str, share_id: str):
    """Update an existing share's permission between view and download (owner-only)."""
    new_permission = request.form.get("permission", "")
    share, error, status = update_share_permission(
        doc_id=doc_id,
        share_id=share_id,
        owner=current_user,
        new_permission=new_permission,
    )
    if error:
        if status in (403, 404):
            if status == 403:
                record_nandini_audit_event(
                    action="unauthorized_access",
                    actor_id=current_user.id,
                    document_id=doc_id,
                    details={"endpoint": "change_permission"},
                    auto_commit=True,
                )
            abort(status)
        flash(error, "danger")
        return redirect(url_for("shares.manage_shares", doc_id=doc_id))

    flash(
        f"Updated permission for {share.recipient.email} to '{share.permission}'.",
        "success",
    )
    return redirect(url_for("shares.manage_shares", doc_id=doc_id))


@shares_bp.post("/documents/<doc_id>/shares/<share_id>/revoke")
@login_required
def revoke_share(doc_id: str, share_id: str):
    """Immediately revoke a recipient's document access (owner or admin only, G2 & G4)."""
    share, error, status = revoke_document_share(
        doc_id=doc_id,
        share_id=share_id,
        actor=current_user,
    )
    if error:
        if status in (403, 404):
            if status == 403:
                record_nandini_audit_event(
                    action="unauthorized_access",
                    actor_id=current_user.id,
                    document_id=doc_id,
                    details={"endpoint": "revoke_share"},
                    auto_commit=True,
                )
            abort(status)
        flash(error, "danger")
        return redirect(url_for("shares.manage_shares", doc_id=doc_id))

    flash(
        f"Access for {share.recipient.email} has been revoked immediately.",
        "warning",
    )
    return redirect(url_for("shares.manage_shares", doc_id=doc_id))
