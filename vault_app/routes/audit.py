"""Append-only audit trail viewing and hash-chain verification routes (G5)."""

from flask import Blueprint, abort, jsonify, render_template, request
from flask_login import current_user, login_required
from sqlalchemy import or_

from vault_app.extensions import db
from vault_app.models import NandiniAuditLog, NandiniDocument
from vault_app.services.audit_service import (
    record_nandini_audit_event,
    verify_nandini_audit_chain,
)

audit_bp = Blueprint("audit", __name__)


@audit_bp.get("/audit")
@login_required
def audit_trail():
    """Show full audit log for admins or owned-document + personal login logs for owners."""
    page = request.args.get("page", 1, type=int)
    is_admin = current_user.role == "admin"

    if is_admin:
        query = NandiniAuditLog.query
        chain_status = verify_nandini_audit_chain()
    else:
        query = NandiniAuditLog.query.filter(
            or_(
                NandiniAuditLog.document_owner_id == current_user.id,
                (
                    (NandiniAuditLog.actor_id == current_user.id)
                    & (NandiniAuditLog.document_id.is_(None))
                ),
            )
        )
        chain_status = None

    pagination = query.order_by(NandiniAuditLog.sequence_number.desc()).paginate(
        page=page, per_page=20, error_out=False
    )
    return render_template(
        "audit/trail.html",
        pagination=pagination,
        chain_status=chain_status,
        scope_label="System-Wide Audit Trail (Admin)" if is_admin else "My Documents & Account Activity",
        doc_filter=None,
    )


@audit_bp.get("/documents/<doc_id>/audit")
@login_required
def document_audit_trail(doc_id: str):
    """Display audit history for a specific document (owner or admin only)."""
    document = db.session.get(NandiniDocument, doc_id)
    if document is not None:
        if document.owner_id != current_user.id and current_user.role != "admin":
            record_nandini_audit_event(
                action="unauthorized_access",
                actor_id=current_user.id,
                document_id=doc_id,
                details={"endpoint": "document_audit"},
                auto_commit=True,
            )
            abort(403)
    else:
        existing_logs = NandiniAuditLog.query.filter_by(document_id=doc_id).first()
        if existing_logs is None:
            abort(404)
        if existing_logs.document_owner_id != current_user.id and current_user.role != "admin":
            record_nandini_audit_event(
                action="unauthorized_access",
                actor_id=current_user.id,
                document_id=doc_id,
                details={"endpoint": "document_audit"},
                auto_commit=True,
            )
            abort(403)

    page = request.args.get("page", 1, type=int)
    pagination = (
        NandiniAuditLog.query.filter_by(document_id=doc_id)
        .order_by(NandiniAuditLog.sequence_number.desc())
        .paginate(page=page, per_page=20, error_out=False)
    )
    return render_template(
        "audit/trail.html",
        pagination=pagination,
        chain_status=verify_nandini_audit_chain() if current_user.role == "admin" else None,
        scope_label=f"Document Audit Log ({doc_id})",
        doc_filter=doc_id,
    )


@audit_bp.get("/api/audit/verify")
@login_required
def verify_audit_api():
    """Verify hash-chain integrity across all audit events (admin-only)."""
    if current_user.role != "admin":
        record_nandini_audit_event(
            action="unauthorized_access",
            actor_id=current_user.id,
            details={"endpoint": "api_audit_verify"},
            auto_commit=True,
        )
        return jsonify({"error": "Administrator privileges required."}), 403

    report = verify_nandini_audit_chain()
    return jsonify(report), (200 if report["valid"] else 409)
