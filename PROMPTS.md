# AI Development Log (`PROMPTS.md`)

This document records genuine AI-assisted development interactions during the construction of **TrustVault**, including the purpose of each prompt, mistakes or limitations identified in AI outputs, and how they were corrected.

---

### Entry 1 — 2026-12-05 — Stage 1: Database Driver & Audit Log Cascade Design

- **Purpose:** Establish TrustVault's Flask application factory, PostgreSQL + Alembic migration setup, and core relational schema (`users`, `documents`, `document_shares`, `audit_logs`) supporting mandatory security gates G1–G5.
- **Prompt used:**
  > Start with Stage 1 – Project Architecture and Environment Setup. Inspect the environment, configure Flask with PostgreSQL, SQLAlchemy, and Flask-Migrate, and design `users`, `documents`, `document_shares`, and `audit_logs` models satisfying TrustVault's security gates (G1–G5).
- **AI output summary:**
  Proposed a Flask application factory (`create_nandini_vault_app`), UUID primary keys across all four tables, `psycopg2-binary` as the PostgreSQL driver for `postgresql://` URLs, and a non-cascading `document_id` reference on `audit_logs`.
- **Mistake / limitation identified:**
  1. Installing `psycopg2-binary` with SQLAlchemy `2.1.10` caused `flask db init` to fail with `ModuleNotFoundError: No module named 'psycopg'`, because SQLAlchemy 2.1 defaults to the `psycopg` (v3) dialect for plain `postgresql://` connection strings.
  2. When designing `audit_logs`, a naive `ForeignKey("documents.id", ondelete="CASCADE")` would have silently wiped a document's historical audit trail upon deletion, breaking Guarantee G5 (complete, tamper-evident history with no gaps).
- **Correction made:**
  1. Replaced `psycopg2-binary` with `psycopg[binary]` (`3.3.9`) in `.venv` and `requirements.txt` so standard `postgresql://` URLs (including Render production URLs) work out of the box with SQLAlchemy 2.1.10.
  2. Kept `document_id` and `document_owner_id` as indexed UUID columns on `NandiniAuditLog` without a cascading foreign key, and wrote `test_audit_log_survives_document_deletion` to verify audit records remain intact after document deletion.
- **Related Git commit:** Consolidated into initial `main` branch upload (`https://github.com/nandu-12-coder/-trustvault-secure-document-sharing/commit/c7218ba38a6521fbc3ac152987e9835da1a58fb4`).

---

### Entry 2 — 2026-12-05 — Stage 2: Input Whitespace Normalization & Session-Fixation CSRF Interaction

- **Purpose:** Implement server-side authentication, Argon2id password hashing, CSRF protection, rate limiting, and session-fixation defense.
- **Prompt used:**
  > Implement Stage 2 – Authentication and Session Security using Argon2id, Flask-Login, Flask-WTF CSRF protection, Flask-Limiter rate limiting, account lockout, and hardened cookies, plus automated Pytest security tests.
- **AI output summary:**
  Implemented `auth_service.py` with Argon2id hashing (`PasswordHasher`), `NandiniRegistrationForm` / `NandiniLoginForm`, `auth_bp` routes (`/register`, `/login`, `/logout`, `/dashboard`) calling `session.clear()` before `login_user()`, and `test_stage2_auth.py`.
- **Mistake / limitation identified:**
  1. `NandiniRegistrationForm` relied on `auth_service.normalize_email()` to trim spaces, so WTForms' `Email()` validator rejected valid user input with accidental leading/trailing spaces (e.g., `"  Nandini@Example.com "`).
  2. The initial Pytest `client` fixture wrapped `yield app.test_client()` inside an outer `with app.app_context():` block, which caused Flask's `g.csrf_token` to leak across separate HTTP requests and fail with HTTP 400 CSRF error on `POST /logout` after `session.clear()` rotated the session on login.
- **Correction made:**
  1. Added `_strip_text` WTForms input filters on `full_name` and `email` in `vault_app/forms/auth_forms.py` so whitespace is trimmed before validation.
  2. Separated `app.app_context()` database setup/teardown from `app.test_client()` in `tests/test_stage2_auth.py` so every HTTP request gets a fresh request/app context, verifying all 7 Stage 2 security tests pass alongside Stage 1 tests (`12 passed`).
- **Related Git commit:** Consolidated into initial `main` branch upload (`https://github.com/nandu-12-coder/-trustvault-secure-document-sharing/commit/c7218ba38a6521fbc3ac152987e9835da1a58fb4`).

---

### Entry 3 — 2026-12-05 — Stage 5: Non-Inline Format Bypass & Admin Least-Privilege in Access Control

- **Purpose:** Enforce centralized server-side document authorization (`nandini_validate_access()`), separate View vs Download permissions (G3), and immediate revocation across all endpoints (G2).
- **Prompt used:**
  > Implement Stage 5 – Secure Document Access and Immediate Revocation with `nandini_validate_access()`, separate view/preview/download endpoints, no-cache headers, and immediate revocation across all routes and APIs.
- **AI output summary:**
  Created centralized `nandini_validate_access(doc_id, user, required_action)` in `vault_app/services/access_service.py`, separate `/documents/<doc_id>/view`, `/documents/<doc_id>/content`, `/documents/<doc_id>/download`, `/api/documents/<doc_id>`, and `POST /documents/<doc_id>/shares/<share_id>/revoke` endpoints, plus a Bootstrap confirmation modal.
- **Mistake / limitation identified:**
  1. Serving every file type through `/documents/<doc_id>/content` with `Content-Disposition: inline` would let a `view`-only user trigger a file download for non-inline Office formats (`.docx`, `.xlsx`), bypassing **G3**.
  2. Granting `admin` users blanket access inside `nandini_validate_access()` would let admins read private user documents without an explicit share, violating least-privilege isolation.
- **Correction made:**
  1. Restricted `/documents/<doc_id>/content` strictly to `INLINE_PREVIEW_MIMES` (`application/pdf`, `image/png`, `image/jpeg`, `text/plain`, `text/csv`), returning `403` for Office formats unless `download` permission is held, and added `Cache-Control: no-store, no-cache, must-revalidate, max-age=0, private` and `X-Content-Type-Options: nosniff` on all document responses.
  2. Separated `required_action="revoke"` (owner or admin per **G4**) from `required_action="view"` / `"download"` (strictly owner or active share recipient), verified by `test_g1_unauthorized_access_blocked_across_all_endpoints` and `test_g3_view_only_cannot_download_until_upgraded`.
- **Related Git commit:** Consolidated into initial `main` branch upload (`https://github.com/nandu-12-coder/-trustvault-secure-document-sharing/commit/c7218ba38a6521fbc3ac152987e9835da1a58fb4`).

---

### Entry 4 — 2026-12-05 — Stage 6: Preventing Double-Logged Views & Ensuring Audit-Transaction Atomicity

- **Purpose:** Build an append-only, SHA-256 hash-chained audit trail (`audit_logs`) guaranteeing exact-once recording and tamper detection (G5).
- **Prompt used:**
  > Implement Stage 6 – Audit Logging and Tamper Evidence (G5) with SHA-256 hash-chained `audit_logs`, exact-once event recording across login/upload/share/view/download/revoke/delete, append-only enforcement, and owner/admin-only audit viewing.
- **AI output summary:**
  Created `vault_app/services/audit_service.py` with `record_nandini_audit_event`, `verify_nandini_audit_chain`, SQLAlchemy `before_update` / `before_delete` immutability guards, `audit_bp` routes (`/audit`, `/documents/<doc_id>/audit`, `/api/audit/verify`), and wired audit hooks across auth, documents, and shares.
- **Mistake / limitation identified:**
  1. Viewing a PDF or image triggers two browser HTTP requests (`/documents/<doc_id>/view` for the preview page and `/documents/<doc_id>/content` for the embedded `<iframe>` / `<img>`). Logging `document_view` on both routes would violate **G5** ("every action writes *exactly one* entry").
  2. Committing audit logs in a separate `db.session.commit()` from the business mutation (`upload`, `share`, `delete`) risks writing a phantom audit record if the main transaction rolls back, or creating a sequence gap if the audit commit fails.
- **Correction made:**
  1. Recorded `document_view` exclusively on `/documents/<doc_id>/view` (and only `unauthorized_access` on 403 probes to `/content`) so viewing any file writes exactly one entry.
  2. Added `auto_commit=False` inside `record_nandini_audit_event()` so mutations flush and commit the domain change and its hash-chained audit entry atomically in one transaction, verified by `test_g5_exact_once_lifecycle_and_hash_chain_integrity` and `test_owner_audit_scope_isolation_and_rollback_atomicity`.
- **Related Git commit:** Consolidated into initial `main` branch upload (`https://github.com/nandu-12-coder/-trustvault-secure-document-sharing/commit/c7218ba38a6521fbc3ac152987e9835da1a58fb4`).

---

### Entry 5 — 2026-12-05 — Stage 7: Flask-Login Permanent Session Downgrade & Static Security Hardening

- **Purpose:** Validate session hijacking/expiration defenses, MIME spoofing checks, concurrency behavior, and static code/security analysis (`ruff` + `bandit`).
- **Prompt used:**
  > Implement Stage 7 – Security Testing and Documentation (`THREATS.md`, advanced tests for session hijacking/expiration, MIME spoofing, concurrency, cross-document share IDOR, Ruff, and Bandit).
- **AI output summary:**
  Configured `login_manager.session_protection = "strong"` alongside `session.permanent = True` and wrote `test_session_strong_protection_blocks_user_agent_hijack_and_expiry` in `tests/test_stage7_advanced_security.py`. Also ran `ruff check` and `bandit -r vault_app -ll`.
- **Mistake / limitation identified:**
  1. Running `test_session_strong_protection_blocks_user_agent_hijack_and_expiry` failed (`200` instead of `302`) when replaying an authenticated cookie with a spoofed `User-Agent`. Inspecting `Flask-Login` 0.6.3 (`LoginManager._session_protection_failed`) revealed that setting `session.permanent = True` causes Flask-Login to downgrade `"strong"` protection to `"basic"` (`if mode == "basic" or sess.permanent:`), leaving the session authenticated.
  2. `ruff check` also flagged a broad `except Exception:` in `vault_app/routes/health.py` and missing `ClassVar` typing on `SQLALCHEMY_ENGINE_OPTIONS`.
- **Correction made:**
  1. Added explicit `tv_ua_hash` (SHA-256 of `User-Agent`) and `tv_last_seen` timestamp tracking on login (`vault_app/routes/auth.py`) plus `@app.before_request` validation (`enforce_session_binding_and_timeout()` in `vault_app/__init__.py`) that immediately logs out and clears the session on User-Agent mismatch or idle timeout—even when `session.permanent = True`.
  2. Narrowed `health.py` exception handling to `except SQLAlchemyError:`, added `ClassVar` typing, and verified Stage 7 historical result `29 passed in 29.53s` (`pytest`), `All checks passed!` (`ruff`), and `0` issues (`bandit`). *(Current full-suite verification on 2026-12-06 after Stage 8 and Remember Me: `36 passed in 22.09s` via `pytest`, `All checks passed!` via `ruff`, and `0` issues via `bandit`.)*
- **Related Git commit:** Consolidated into initial `main` branch upload (`https://github.com/nandu-12-coder/-trustvault-secure-document-sharing/commit/c7218ba38a6521fbc3ac152987e9835da1a58fb4`).

---

### Entry 6 — 2026-12-06 — Remember Me Cookie Restoration & Session Protection Interaction

- **Purpose:** Add a secure Remember Me checkbox and browser password manager compatibility (`autocomplete="username"` / `current-password"`) without storing raw passwords on the client or weakening session security.
- **Prompt used:**
  > Add Remember Me / Saved Login Credentials to the existing login page while preserving all existing authentication, CSRF, and session security logic.
- **AI output summary:**
  Added `remember_me` (`BooleanField`) to `NandiniLoginForm`, passed `remember=bool(form.remember_me.data)` to `login_user()`, added standard `autocomplete` HTML attributes in `login.html`, and wrote `tests/test_remember_me.py`.
- **Mistake / limitation identified:**
  1. When testing cookie-restored login (`remember_token` valid after deleting the transient `session` cookie), the first `GET /dashboard` returned `200`, but the second `GET /dashboard` redirected to `/login` (`302`). Flask-Login restores `_user_id` without setting `session["_id"]` or `session.permanent = True`, causing `session_protection = "strong"` to evict the restored session on the very next request.
  2. On a failed login with `remember_me=y`, Flask-Login emits an expired `remember_token=; Max-Age=0` deletion cookie, which initially tripped a naive `not c.startswith("remember_token=")` test check.
- **Correction made:**
  1. Connected `@user_loaded_from_cookie.connect_via(app)` (`bind_remembered_session()` in `vault_app/__init__.py`) to set `session.permanent = True`, `tv_ua_hash`, and `tv_last_seen` when restoring a remembered user, preserving both multi-request persistence and User-Agent session binding.
  2. Refined `tests/test_remember_me.py` to distinguish non-empty tokens from `remember_token=;` deletion cookies, passing all 4 Remember Me tests cleanly.
- **Related Git commit:** Consolidated into initial `main` branch upload (`https://github.com/nandu-12-coder/-trustvault-secure-document-sharing/commit/c7218ba38a6521fbc3ac152987e9835da1a58fb4`).
