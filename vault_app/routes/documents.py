"""Document upload, listing, preview, download, and owner-only deletion routes."""

import io

from flask import (
    Blueprint,
    Response,
    abort,
    flash,
    jsonify,
    make_response,
    redirect,
    render_template,
    request,
    send_file,
    url_for,
)
from flask_login import current_user, login_required

from vault_app.forms.document_forms import NandiniUploadForm
from vault_app.services.access_service import nandini_validate_access
from vault_app.services.audit_service import record_nandini_audit_event
from vault_app.services.document_service import (
    delete_nandini_document,
    get_authorized_document_details,
    list_owned_documents,
    list_shared_documents_for_user,
    upload_nandini_document,
)
from vault_app.services.storage_service import read_and_decrypt_file

docs_bp = Blueprint("documents", __name__)

INLINE_PREVIEW_MIMES = {
    "application/pdf",
    "image/png",
    "image/jpeg",
    "text/plain",
    "text/csv",
}


def _apply_no_cache_headers(resp: Response) -> Response:
    """Prevent browser or proxy caching of sensitive document responses (G2)."""
    resp.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0, private"
    resp.headers["Pragma"] = "no-cache"
    resp.headers["Expires"] = "0"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    return resp


@docs_bp.route("/documents/upload", methods=["GET", "POST"])
@login_required
def upload_document():
    """Upload a private confidential file encrypted at rest."""
    form = NandiniUploadForm()
    if form.validate_on_submit():
        doc, error = upload_nandini_document(
            owner=current_user,
            title=form.title.data,
            file_storage=form.document.data,
        )
        if error:
            flash(error, "danger")
        elif doc is not None:
            flash(
                f'Document "{doc.title}" encrypted and stored privately.',
                "success",
            )
            return redirect(url_for("documents.document_detail", doc_id=doc.id))

    return render_template("documents/upload.html", form=form)


@docs_bp.get("/documents/mine")
@login_required
def my_documents():
    """List documents owned by the current authenticated user."""
    page = request.args.get("page", 1, type=int)
    pagination = list_owned_documents(current_user.id, page=page, per_page=10)
    return render_template("documents/my_documents.html", pagination=pagination)


@docs_bp.get("/documents/shared")
@login_required
def shared_documents():
    """List documents actively shared with the current authenticated user."""
    page = request.args.get("page", 1, type=int)
    pagination = list_shared_documents_for_user(current_user.id, page=page, per_page=10)
    return render_template("documents/shared_documents.html", pagination=pagination)


@docs_bp.get("/documents/<doc_id>")
@login_required
def document_detail(doc_id: str):
    """Display document metadata only if current user is owner or active share recipient."""
    document, access_level, status = get_authorized_document_details(doc_id, current_user)
    if document is None:
        if status == 403:
            record_nandini_audit_event(
                action="unauthorized_access",
                actor_id=current_user.id,
                document_id=doc_id,
                details={"endpoint": "document_detail"},
                auto_commit=True,
            )
        abort(status)

    resp = make_response(
        render_template(
            "documents/detail.html",
            document=document,
            access_level=access_level,
        )
    )
    return _apply_no_cache_headers(resp)


@docs_bp.get("/documents/<doc_id>/view")
@login_required
def view_document(doc_id: str):
    """Render secure document preview page for owner or active view/download recipient."""
    document, access_level, status = nandini_validate_access(
        doc_id, current_user, required_action="view"
    )
    if document is None:
        if status == 403:
            record_nandini_audit_event(
                action="unauthorized_access",
                actor_id=current_user.id,
                document_id=doc_id,
                details={"endpoint": "view"},
                auto_commit=True,
            )
        abort(status)

    text_preview = None
    if document.mime_type in {"text/plain", "text/csv"}:
        plaintext = read_and_decrypt_file(
            document.storage_key,
            expected_sha256=document.sha256_checksum,
        )
        text_preview = plaintext.decode("utf-8", errors="replace")

    record_nandini_audit_event(
        action="document_view",
        actor_id=current_user.id,
        document_id=document.id,
        document_owner_id=document.owner_id,
        details={"access_level": access_level},
        auto_commit=True,
    )

    resp = make_response(
        render_template(
            "documents/preview.html",
            document=document,
            access_level=access_level,
            text_preview=text_preview,
            supports_inline=document.mime_type in INLINE_PREVIEW_MIMES,
        )
    )
    return _apply_no_cache_headers(resp)


@docs_bp.get("/documents/<doc_id>/content")
@login_required
def stream_document_content(doc_id: str):
    """Stream decrypted file inline for authorized preview (blocks non-inline Office downloads)."""
    document, _access_level, status = nandini_validate_access(
        doc_id, current_user, required_action="view"
    )
    if document is None:
        if status == 403:
            record_nandini_audit_event(
                action="unauthorized_access",
                actor_id=current_user.id,
                document_id=doc_id,
                details={"endpoint": "content"},
                auto_commit=True,
            )
        abort(status)

    if document.mime_type not in INLINE_PREVIEW_MIMES:
        record_nandini_audit_event(
            action="unauthorized_access",
            actor_id=current_user.id,
            document_id=document.id,
            document_owner_id=document.owner_id,
            details={"endpoint": "content_non_inline"},
            auto_commit=True,
        )
        abort(403)

    plaintext = read_and_decrypt_file(
        document.storage_key,
        expected_sha256=document.sha256_checksum,
    )
    resp = send_file(
        io.BytesIO(plaintext),
        mimetype=document.mime_type,
        as_attachment=False,
        download_name=document.original_filename,
    )
    return _apply_no_cache_headers(resp)


@docs_bp.get("/documents/<doc_id>/download")
@login_required
def download_document(doc_id: str):
    """Download decrypted document as attachment (strictly requires owner or download permission)."""
    document, access_level, status = nandini_validate_access(
        doc_id, current_user, required_action="download"
    )
    if document is None:
        if status == 403:
            record_nandini_audit_event(
                action="unauthorized_access",
                actor_id=current_user.id,
                document_id=doc_id,
                details={"endpoint": "download"},
                auto_commit=True,
            )
        abort(status)

    plaintext = read_and_decrypt_file(
        document.storage_key,
        expected_sha256=document.sha256_checksum,
    )
    record_nandini_audit_event(
        action="document_download",
        actor_id=current_user.id,
        document_id=document.id,
        document_owner_id=document.owner_id,
        details={"access_level": access_level},
        auto_commit=True,
    )
    resp = send_file(
        io.BytesIO(plaintext),
        mimetype=document.mime_type,
        as_attachment=True,
        download_name=document.original_filename,
    )
    return _apply_no_cache_headers(resp)


@docs_bp.get("/api/documents/<doc_id>")
@login_required
def api_document_info(doc_id: str):
    """Authorized JSON metadata API endpoint enforcing G1 and G2 server-side."""
    document, access_level, status = nandini_validate_access(
        doc_id, current_user, required_action="view"
    )
    if document is None:
        if status == 403:
            record_nandini_audit_event(
                action="unauthorized_access",
                actor_id=current_user.id,
                document_id=doc_id,
                details={"endpoint": "api_document_info"},
                auto_commit=True,
            )
        msg = "Document not found." if status == 404 else "Access denied."
        return jsonify({"error": msg}), status

    resp = jsonify(
        {
            "id": document.id,
            "title": document.title,
            "original_filename": document.original_filename,
            "mime_type": document.mime_type,
            "file_size": document.file_size,
            "sha256_checksum": document.sha256_checksum,
            "access_level": access_level,
        }
    )
    return _apply_no_cache_headers(resp), 200


@docs_bp.post("/documents/<doc_id>/delete")
@login_required
def delete_document(doc_id: str):
    """Delete a document (owner or admin only, CSRF-protected POST)."""
    ok, error, status = delete_nandini_document(doc_id, current_user)
    if not ok:
        if status in (403, 404):
            abort(status)
        flash(error or "Unable to delete document.", "danger")
        return redirect(url_for("documents.my_documents"))

    flash("Document deleted permanently.", "info")
    return redirect(url_for("documents.my_documents"))
