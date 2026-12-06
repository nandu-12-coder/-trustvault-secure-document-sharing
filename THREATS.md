# TrustVault Threat Model (`THREATS.md`)

**Author:** Gunji Nandini  
**Application:** TrustVault — Secure Document-Sharing System  
**Mandatory Gates Covered:** G1 (Unauthorized Access Prevention), G2 (Immediate Revocation), G3 (Permission Enforcement), G4 (Owner-Only Management), G5 (Complete, Tamper-Evident Audit Trail)

This document details every realistic attack vector analyzed during TrustVault's design, how the server code stops each threat, and the automated Pytest cases that prove each defense holds.

---

## 1. Direct Document ID / URL Guessing & IDOR (Gate G1)

- **Threat Description:** An authenticated user guesses or substitutes another user's `document_id` in web routes (`/documents/<doc_id>`, `/view`, `/content`, `/download`) or API endpoints (`/api/documents/<doc_id>`).
- **Attack Scenario:** Bob signs in with a valid account and requests `/documents/<alice_doc_uuid>/download` or `/api/documents/<alice_doc_uuid>` for a file Alice never shared with him, or probes sequential/random UUIDs.
- **Impact:** Unauthorized disclosure of confidential files and metadata.
- **Mitigation in TrustVault:**
  - All primary keys use random UUIDv4 identifiers (`users`, `documents`, `document_shares`, `audit_logs`), preventing sequential enumeration.
  - Every document route and API endpoint calls `nandini_validate_access()` in `vault_app/services/access_service.py`, which performs a live database check confirming `document.owner_id == user.id` or an active `NandiniDocumentShare` (`is_active=True`).
  - Even `role="admin"` users without an explicit active share receive `403 Forbidden` on private document contents (`view`, `content`, `download`).
- **Security Tests:**
  - `tests/test_stage3_documents.py::test_private_by_default_and_owner_only_delete_enforced`
  - `tests/test_stage5_access_revocation.py::test_g1_unauthorized_access_blocked_across_all_endpoints`
- **Observed Result:** **PASS** — Strangers and unshared admins receive `403` across all document HTML/API routes; unauthenticated requests receive `302`/`401`; nonexistent UUIDs return `404`.

---

## 2. Accessing Documents After Revocation & Cached Copy Replay (Gate G2)

- **Threat Description:** A previously authorized recipient continues accessing a document through saved bookmarks, direct download URLs, API calls, concurrent requests, or browser/proxy caches after the owner revokes their access.
- **Attack Scenario:** Bob previously had `download` access to Alice's roadmap document and saved `/documents/<doc_id>/download` and `/api/documents/<doc_id>`. Alice revokes Bob's share; Bob replays those exact links immediately and during concurrent requests.
- **Impact:** Prolonged unauthorized access after trust is withdrawn.
- **Mitigation in TrustVault:**
  - `revoke_document_share()` in `vault_app/services/share_service.py` immediately sets `is_active = False` and `revoked_at = utc_now()` inside a database transaction.
  - TrustVault never issues long-lived public file URLs or caches authorization decisions in session/memory; `nandini_validate_access()` queries the live database on every request.
  - `_apply_no_cache_headers()` in `vault_app/routes/documents.py` sets `Cache-Control: no-store, no-cache, must-revalidate, max-age=0, private`, `Pragma: no-cache`, `Expires: 0`, and `X-Content-Type-Options: nosniff` on every document response.
- **Security Tests:**
  - `tests/test_stage5_access_revocation.py::test_g2_and_g4_immediate_revocation_and_owner_only_revoke`
  - `tests/test_stage7_advanced_security.py::test_concurrent_revoke_and_download_never_leaks_after_revocation`
- **Observed Result:** **PASS** — Every path (`/documents/<id>`, `/view`, `/content`, `/download`, `/api/documents/<id>`) immediately returns `403` post-revocation, and interleaved concurrent download/revoke threads never return `200` after revocation completes.

---

## 3. View-Only Privilege Bypass / Unauthorized Download (Gate G3)

- **Threat Description:** A user granted `view` permission attempts to download the document directly or trick the inline preview endpoint into triggering an Office file download.
- **Attack Scenario:** Bob is granted `view` permission on a PDF and a DOCX. Knowing the download URL convention, he directly requests `GET /documents/<doc_id>/download` or `GET /documents/<docx_id>/content`.
- **Impact:** Uncontrolled local exfiltration of view-only documents.
- **Mitigation in TrustVault:**
  - `/documents/<doc_id>/download` calls `nandini_validate_access(..., required_action="download")`, which strictly requires `owner` or `share.permission == "download"`.
  - `/documents/<doc_id>/content` restricts inline streaming strictly to `INLINE_PREVIEW_MIMES` (`pdf`, `png`, `jpeg`, `txt`, `csv`) and returns `403` for non-inline Office formats (`.docx`, `.xlsx`) unless downloaded via `/download` with `download` permission.
- **Security Test:**
  - `tests/test_stage5_access_revocation.py::test_g3_view_only_cannot_download_until_upgraded`
- **Observed Result:** **PASS** — View-only user receives `200` on `/view` and inline PDF `/content`, `403` on `/download` and `.docx` `/content`, and only succeeds on `/download` (`200`) after the owner upgrades the share to `download`.

---

## 4. Non-Owner Sharing, Permission Tampering & Unauthorized Deletion (Gate G4)

- **Threat Description:** A stranger or an existing share recipient attempts to share someone else's document, escalate their own share from `view` to `download`, revoke another user's access, delete the document, or swap `share_id` across documents.
- **Attack Scenario:** Bob (with `download` access on Doc B) posts to `/documents/<doc_b_id>/share`, `/shares/<share_id>/permission`, `/shares/<share_id>/revoke`, or `/delete`; or an owner posts `share_b_id` under `/documents/<doc_a_id>/shares/...`.
- **Impact:** Unauthorized redistribution, privilege escalation, or destructive data loss.
- **Mitigation in TrustVault:**
  - `nandini_validate_access(..., required_action="manage")` enforces strict `document.owner_id == user.id` for share management and permission updates.
  - `revoke_document_share()` and `delete_nandini_document()` strictly enforce `owner` (or `admin` per G4) server-side.
  - All share updates/revocations filter by both `id == share_id` **and** `document_id == document.id`, blocking cross-document `share_id` IDOR.
  - Database `CheckConstraint` blocks self-sharing, and `UniqueConstraint("document_id", "shared_with_user_id")` prevents duplicate share rows.
- **Security Tests:**
  - `tests/test_stage3_documents.py::test_private_by_default_and_owner_only_delete_enforced`
  - `tests/test_stage4_sharing.py::test_owner_can_share_update_permission_and_block_duplicates`
  - `tests/test_stage4_sharing.py::test_non_owner_and_recipient_cannot_manage_sharing`
  - `tests/test_stage5_access_revocation.py::test_g2_and_g4_immediate_revocation_and_owner_only_revoke`
  - `tests/test_stage7_advanced_security.py::test_cross_document_share_idor_and_csrf_on_mutations`
- **Observed Result:** **PASS** — All unauthorized management, revoke, and delete calls return `403`; duplicate shares return `409`; cross-document `share_id` calls return `404`.

---

## 5. Audit Log Alteration, Deletion & Transaction Gaps (Gate G5)

- **Threat Description:** An attacker or insider attempts to edit/delete audit log entries, cause double-logged/missing events during errors, or read another owner's confidential document activity.
- **Attack Scenario:** An ORM call modifies or deletes a `NandiniAuditLog` row; an upload DB commit fails mid-transaction; raw SQL alters row `#2` or deletes row `#1`; or a non-owner opens `/documents/<doc_id>/audit` or `/api/audit/verify`.
- **Impact:** Loss of forensic non-repudiation or undetected tampering.
- **Mitigation in TrustVault:**
  - No application route exists to update or delete `audit_logs`.
  - SQLAlchemy `before_update` and `before_delete` listeners on `NandiniAuditLog` in `vault_app/services/audit_service.py` raise `PermissionError`.
  - `record_nandini_audit_event(..., auto_commit=False)` executes in the same DB transaction as mutations (`upload`, `share`, `permission_update`, `revoke`, `delete`), guaranteeing atomic exact-once logging.
  - Every row links via `sequence_number` and `previous_hash` -> SHA-256 `event_hash`, verified by `verify_nandini_audit_chain()`.
  - `NandiniAuditLog.document_id` avoids `ON DELETE CASCADE` so deleting a document preserves its full audit history.
- **Security Tests:**
  - `tests/test_stage1_foundation.py::test_audit_log_survives_document_deletion`
  - `tests/test_stage6_audit.py::test_g5_exact_once_lifecycle_and_hash_chain_integrity`
  - `tests/test_stage6_audit.py::test_g5_append_only_orm_block_and_tamper_detection`
  - `tests/test_stage6_audit.py::test_owner_audit_scope_isolation_and_rollback_atomicity`
- **Observed Result:** **PASS** — All lifecycle events write once, survive deletion, block ORM edits/deletes, detect raw SQL tampering/gaps, enforce owner/admin scope, and roll back cleanly on DB failure.

---

## 6. Direct Static File Exposure, Path Traversal & Spoofed Malware Uploads

- **Threat Description:** Attackers upload executables disguised as PDFs, HTML/XSS scripts inside `.txt` files, path-traversal filenames (`../../evil.pdf`), oversized payloads, or attempt to fetch files directly via `/static/...`.
- **Attack Scenario:** An attacker uploads `MZ\x90\x00` renamed to `fake.pdf` with `Content-Type: application/pdf`, or requests `/static/<storage_key>`.
- **Impact:** Arbitrary server filesystem overwrite, stored XSS, DoS, or unauthenticated file download.
- **Mitigation in TrustVault:**
  - Uploaded files are stored in `private_storage/` outside `vault_app/static/` under random `<uuid>.enc` keys (`storage_service.py`).
  - `resolve_private_path()` validates that resolved paths remain strictly inside `TRUSTVAULT_STORAGE_DIR`.
  - `nandini_validate_upload()` validates extension, MIME type, size (`MAX_CONTENT_LENGTH` -> `413`), and actual magic bytes/ZIP structure.
  - All files are encrypted at rest with Fernet (`cryptography.fernet.Fernet`) and verified against `sha256_checksum` on decryption.
- **Security Tests:**
  - `tests/test_stage3_documents.py::test_upload_encrypts_at_rest_computes_sha256_and_blocks_static_access`
  - `tests/test_stage3_documents.py::test_path_traversal_storage_key_rejected`
  - `tests/test_stage3_documents.py::test_malicious_spoofed_and_oversized_uploads_rejected`
  - `tests/test_stage7_advanced_security.py::test_mime_spoofing_and_ciphertext_tampering_caught`
- **Observed Result:** **PASS** — Spoofed extensions/MIME types, traversal keys, HTML payloads, oversized files (`413`), `/static/...` probes (`404`), and on-disk ciphertext tampering are all rejected.

---

## 7. Brute-Force Login, Credential Theft, CSRF, Session Hijacking & Open Redirects

- **Threat Description:** Attackers brute-force user passwords, replay stolen session cookies from another client, forge cross-site POST requests, register with `role="admin"`, or abuse `?next=` redirects for phishing.
- **Attack Scenario:** Automated login spraying, submitting `POST /register` with `role=admin`, submitting forged forms without `csrf_token`, replaying a cookie with a different `User-Agent`, or linking `/login?next=//evil.example`.
- **Impact:** Account takeover, privilege escalation, or forged state changes.
- **Mitigation in TrustVault:**
  - Passwords are hashed with **Argon2id** (`argon2-cffi`); `register_nandini_user()` hardcodes `role="user"`.
  - Login combines `Flask-Limiter` IP throttling (`10 per minute`) with per-account lockout (`MAX_FAILED_LOGIN_ATTEMPTS=5` -> `15` min lock) and timing-equalized dummy verification.
  - `CSRFProtect` protects all forms and POST endpoints (`logout`, `upload`, `delete`, `share`, `permission`, `revoke`).
  - Cookies set `HttpOnly`, `SameSite=Lax`, and `Secure` (production); `enforce_session_binding_and_timeout()` in `vault_app/__init__.py` enforces User-Agent SHA-256 binding and idle expiration even with `session.permanent = True`.
  - `_is_safe_redirect_url()` blocks external and protocol-relative (`//`) `?next=` redirects.
- **Security Tests:**
  - `tests/test_stage2_auth.py` (all 7 tests)
  - `tests/test_stage7_advanced_security.py::test_session_strong_protection_blocks_user_agent_hijack_and_expiry`
  - `tests/test_stage7_advanced_security.py::test_cross_document_share_idor_and_csrf_on_mutations`
- **Observed Result:** **PASS** — Brute force triggers lockout & `429`, CSRF returns `400`, role injection is ignored, stolen-UA & expired sessions are logged out (`302`), and open redirects fall back safely to `/dashboard`.

---

## 8. Remember-Me Cookie & Client-Side Credential Misuse

- **Threat Description:** A Remember Me feature leaks raw passwords into `localStorage`/`sessionStorage` or cookies, keeps a persistent login cookie active after logout, or weakens session hijacking protection when restoring from a persistent cookie.
- **Attack Scenario:** Inspecting browser storage or `Set-Cookie` headers after checking Remember Me; replaying a `remember_token` after logout or from a mismatched `User-Agent`.
- **Impact:** Plain-text credential theft via XSS, persistent unauthorized access post-logout, or session hijacking.
- **Mitigation in TrustVault:**
  - Never stores raw passwords in `localStorage`, `sessionStorage`, database columns, or cookies; relies on native browser password managers (`autocomplete="username"` / `autocomplete="current-password"`) when checked and hints `autocomplete="off"` on submit when unchecked.
  - Flask-Login's `remember_token` stores only an HMAC-signed user ID for 7 days (`REMEMBER_COOKIE_HTTPONLY=True`, `REMEMBER_COOKIE_SAMESITE="Lax"`, `REMEMBER_COOKIE_SECURE=True` in production).
  - `bind_remembered_session()` (`@user_loaded_from_cookie` in `vault_app/__init__.py`) enforces User-Agent binding and idle timeout on remembered sessions, and `POST /logout` revokes both `session` and `remember_token`.
- **Security Tests:**
  - `tests/test_remember_me.py` (all 4 tests)
- **Observed Result:** **PASS** — All 4 Remember Me tests passed, confirming `HttpOnly`/`SameSite=Lax` cookie flags, zero plaintext password storage, revocation on logout, and unchanged CSRF/lockout enforcement.
