"""Stage 5 security tests verifying Mandatory Gates G1, G2, G3, and G4."""

import io
import re
import uuid
import zipfile

import pytest
from cryptography.fernet import Fernet

from vault_app import create_nandini_vault_app
from vault_app.extensions import db, limiter
from vault_app.models import NandiniDocument, NandiniDocumentShare, NandiniUser


def _extract_csrf_token(html_bytes: bytes) -> str:
    match = re.search(r'name="csrf_token"[^>]*value="([^"]+)"', html_bytes.decode("utf-8"))
    assert match is not None
    return match.group(1)


@pytest.fixture()
def app(tmp_path):
    """Isolated Flask app for Stage 5 gate testing."""
    db_file = tmp_path / "test_stage5.db"
    storage_dir = tmp_path / "private_storage"

    flask_app = create_nandini_vault_app(
        config_name="testing",
        config_overrides={
            "SQLALCHEMY_DATABASE_URI": f"sqlite:///{db_file}",
            "TRUSTVAULT_STORAGE_DIR": str(storage_dir),
            "SECRET_KEY": "stage5-test-secret-key",
            "TRUSTVAULT_ENCRYPTION_KEY": Fernet.generate_key().decode("ascii"),
        },
    )
    with flask_app.app_context():
        db.create_all()

    yield flask_app

    with flask_app.app_context():
        limiter.reset()
        db.session.remove()
        db.drop_all()


def _register_and_login(app, email: str, full_name: str, make_admin: bool = False):
    client = app.test_client()
    reg_page = client.get("/register")
    client.post(
        "/register",
        data={
            "csrf_token": _extract_csrf_token(reg_page.data),
            "full_name": full_name,
            "email": email,
            "password": "Vault@Strong2026!",
            "confirm_password": "Vault@Strong2026!",
        },
    )
    if make_admin:
        with app.app_context():
            u = NandiniUser.query.filter_by(email=email.lower()).first()
            u.role = "admin"
            db.session.commit()

    login_page = client.get("/login")
    resp = client.post(
        "/login",
        data={
            "csrf_token": _extract_csrf_token(login_page.data),
            "email": email,
            "password": "Vault@Strong2026!",
        },
    )
    assert resp.status_code == 302
    return client


def _upload_sample_doc(app, client, title: str, filename: str, payload: bytes, mime: str) -> str:
    page = client.get("/documents/upload")
    resp = client.post(
        "/documents/upload",
        data={
            "csrf_token": _extract_csrf_token(page.data),
            "title": title,
            "document": (io.BytesIO(payload), filename, mime),
        },
        content_type="multipart/form-data",
        follow_redirects=False,
    )
    assert resp.status_code == 302
    with app.app_context():
        return NandiniDocument.query.filter_by(title=title).first().id


def _make_minimal_docx() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("[Content_Types].xml", "<Types></Types>")
        zf.writestr("word/document.xml", "<w:document/>")
    return buf.getvalue()


def test_g1_unauthorized_access_blocked_across_all_endpoints(app):
    """Unshared users, guessed IDs, and admins without shares cannot reach private documents (G1)."""
    alice = _register_and_login(app, "alice5@example.com", "Alice Owner")
    stranger = _register_and_login(app, "stranger5@example.com", "Stranger")
    admin = _register_and_login(app, "admin5@example.com", "Admin User", make_admin=True)
    anon = app.test_client()

    doc_id = _upload_sample_doc(
        app, alice, "Confidential Merger", "merger.pdf", b"%PDF-1.4\nSecretData", "application/pdf"
    )

    # Unauthenticated access blocked
    assert anon.get(f"/documents/{doc_id}/view", follow_redirects=False).status_code == 302
    assert anon.get(f"/documents/{doc_id}/download", follow_redirects=False).status_code == 302
    assert anon.get(f"/api/documents/{doc_id}").status_code == 401

    # Stranger blocked on every endpoint (403)
    for path in (
        f"/documents/{doc_id}",
        f"/documents/{doc_id}/view",
        f"/documents/{doc_id}/content",
        f"/documents/{doc_id}/download",
        f"/api/documents/{doc_id}",
    ):
        assert stranger.get(path).status_code == 403

    # Admin without explicit share cannot read private file content
    assert admin.get(f"/documents/{doc_id}/view").status_code == 403
    assert admin.get(f"/documents/{doc_id}/download").status_code == 403

    # Random guessed UUID returns 404
    random_id = str(uuid.uuid4())
    assert stranger.get(f"/documents/{random_id}/view").status_code == 404
    assert stranger.get(f"/api/documents/{random_id}").status_code == 404


def test_g3_view_only_cannot_download_until_upgraded(app):
    """View-only user can view inline with no-store headers, but download is 403 until upgraded (G3)."""
    alice = _register_and_login(app, "alice_g3@example.com", "Alice Owner")
    bob = _register_and_login(app, "bob_g3@example.com", "Bob Viewer")

    pdf_bytes = b"%PDF-1.4\nConfidential PDF Payload"
    doc_id = _upload_sample_doc(app, alice, "Salary Sheet", "salaries.pdf", pdf_bytes, "application/pdf")
    docx_id = _upload_sample_doc(
        app,
        alice,
        "Contract DOCX",
        "contract.docx",
        _make_minimal_docx(),
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    )

    # Share PDF and DOCX as view-only
    for target_id in (doc_id, docx_id):
        sp = alice.get(f"/documents/{target_id}/share")
        alice.post(
            f"/documents/{target_id}/share",
            data={
                "csrf_token": _extract_csrf_token(sp.data),
                "recipient_email": "bob_g3@example.com",
                "permission": "view",
            },
        )

    # Bob can preview PDF & fetch inline content, with strict no-store headers
    view_resp = bob.get(f"/documents/{doc_id}/view")
    assert view_resp.status_code == 200
    assert "no-store" in view_resp.headers["Cache-Control"]
    assert b"View-Only Mode" in view_resp.data

    content_resp = bob.get(f"/documents/{doc_id}/content")
    assert content_resp.status_code == 200
    assert content_resp.data == pdf_bytes
    assert content_resp.headers["Content-Disposition"].startswith("inline")
    assert content_resp.headers["X-Content-Type-Options"] == "nosniff"
    assert "no-store" in content_resp.headers["Cache-Control"]

    # Bob CANNOT download PDF or stream/download non-inline DOCX while view-only
    assert bob.get(f"/documents/{doc_id}/download").status_code == 403
    assert bob.get(f"/documents/{docx_id}/content").status_code == 403
    assert bob.get(f"/documents/{docx_id}/download").status_code == 403

    # Owner upgrades Bob to download on PDF
    with app.app_context():
        share_id = NandiniDocumentShare.query.filter_by(document_id=doc_id).first().id

    sp2 = alice.get(f"/documents/{doc_id}/share")
    alice.post(
        f"/documents/{doc_id}/shares/{share_id}/permission",
        data={"csrf_token": _extract_csrf_token(sp2.data), "permission": "download"},
    )

    dl_resp = bob.get(f"/documents/{doc_id}/download")
    assert dl_resp.status_code == 200
    assert dl_resp.data == pdf_bytes
    assert "attachment" in dl_resp.headers["Content-Disposition"]
    assert "no-store" in dl_resp.headers["Cache-Control"]


def test_g2_and_g4_immediate_revocation_and_owner_only_revoke(app):
    """Revocation takes effect immediately across all routes/APIs, and non-owners cannot revoke (G2 & G4)."""
    alice = _register_and_login(app, "alice_g2@example.com", "Alice Owner")
    bob = _register_and_login(app, "bob_g2@example.com", "Bob Recipient")
    eve = _register_and_login(app, "eve_g2@example.com", "Eve Outsider")

    txt_bytes = b"Top secret quarterly roadmap."
    doc_id = _upload_sample_doc(app, alice, "Roadmap TXT", "roadmap.txt", txt_bytes, "text/plain")

    sp = alice.get(f"/documents/{doc_id}/share")
    alice.post(
        f"/documents/{doc_id}/share",
        data={
            "csrf_token": _extract_csrf_token(sp.data),
            "recipient_email": "bob_g2@example.com",
            "permission": "download",
        },
    )

    with app.app_context():
        share_id = NandiniDocumentShare.query.filter_by(document_id=doc_id).first().id

    # Verify Bob currently has full access via web, download, and API
    assert bob.get(f"/documents/{doc_id}/view").status_code == 200
    assert bob.get(f"/documents/{doc_id}/download").status_code == 200
    assert bob.get(f"/api/documents/{doc_id}").status_code == 200

    # Non-owner (Bob or Eve) CANNOT revoke (G4)
    bob_dash = bob.get("/dashboard")
    assert (
        bob.post(
            f"/documents/{doc_id}/shares/{share_id}/revoke",
            data={"csrf_token": _extract_csrf_token(bob_dash.data)},
        ).status_code
        == 403
    )
    eve_dash = eve.get("/dashboard")
    assert (
        eve.post(
            f"/documents/{doc_id}/shares/{share_id}/revoke",
            data={"csrf_token": _extract_csrf_token(eve_dash.data)},
        ).status_code
        == 403
    )

    # Owner revokes Bob's access
    sp_rev = alice.get(f"/documents/{doc_id}/share")
    rev_resp = alice.post(
        f"/documents/{doc_id}/shares/{share_id}/revoke",
        data={"csrf_token": _extract_csrf_token(sp_rev.data)},
        follow_redirects=False,
    )
    assert rev_resp.status_code == 302

    # G2: Every single path that worked 1 second ago MUST immediately fail with 403
    for path in (
        f"/documents/{doc_id}",
        f"/documents/{doc_id}/view",
        f"/documents/{doc_id}/content",
        f"/documents/{doc_id}/download",
        f"/api/documents/{doc_id}",
    ):
        assert bob.get(path).status_code == 403

    assert b"Roadmap TXT" not in bob.get("/documents/shared").data

    # Owner can re-grant access later cleanly (reactivating the share row)
    sp_regrant = alice.get(f"/documents/{doc_id}/share")
    regrant_resp = alice.post(
        f"/documents/{doc_id}/share",
        data={
            "csrf_token": _extract_csrf_token(sp_regrant.data),
            "recipient_email": "bob_g2@example.com",
            "permission": "view",
        },
        follow_redirects=False,
    )
    assert regrant_resp.status_code == 302
    assert bob.get(f"/documents/{doc_id}/view").status_code == 200
    assert bob.get(f"/documents/{doc_id}/download").status_code == 403
