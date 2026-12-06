# TrustVault — Secure Document-Sharing System

> Repository: `-trustvault-secure-document-sharing`

Built by **Gunji Nandini** for the Snovasys Fresher Hiring Challenge 2026.

TrustVault is a security-first Flask + PostgreSQL document-sharing platform enforcing server-side authorization (`view` vs `download`), immediate access revocation, Fernet encryption at rest outside `static/`, Argon2id authentication, and a tamper-evident SHA-256 hash-chained audit trail.

## Mandatory Security Gates Verified

- **G1 — Unauthorized Access Prevention:** Private by default; all routes & `/api/documents/<doc_id>` enforce live DB checks via `nandini_validate_access()`.
- **G2 — Immediate Revocation:** Revoking a share sets `is_active=False` immediately; no cached permissions or public URLs; `Cache-Control: no-store` on all document responses.
- **G3 — Permission Enforcement:** Separate `/view`, `/content`, and `/download` endpoints; `view`-only recipients receive `403` on downloads and non-inline Office streams.
- **G4 — Owner-Only Controls:** Only document owners manage sharing/permissions; only owners (or admins) can revoke or delete.
- **G5 — Tamper-Evident Audit Trail:** Append-only `audit_logs` with ORM `before_update`/`before_delete` immutability guards, monotonic `sequence_number`, SHA-256 `previous_hash` -> `event_hash` chaining, and `/api/audit/verify`.

## All 12 Implemented Screens

1. **Landing Page** (`/`) — TrustVault security overview and CTAs.
2. **Registration Page** (`/register`) — Argon2id hashing, strong password policy, CSRF protection.
3. **Login Page** (`/login`) — Rate limiting (`10/min`), account lockout, session binding.
4. **User Dashboard** (`/dashboard`) — Owned count, shared-with-me count, active shares granted, recent uploads, recent security activity.
5. **Upload Document Page** (`/documents/upload`) — Magic-byte + MIME + size validation + Fernet encryption.
6. **My Documents Page** (`/documents/mine`) — Paginated owned files with access status badges and delete actions.
7. **Shared With Me Page** (`/documents/shared`) — Paginated active shares with View / Download actions.
8. **Share Document Page** (`/documents/<doc_id>/share`) — Live colleague email search, grant/update permissions.
9. **Document Preview Page** (`/documents/<doc_id>/view`) — Secure inline preview for PDF, images, and text/CSV.
10. **Audit Trail Page** (`/audit` & `/documents/<doc_id>/audit`) — Scoped append-only history & admin chain verification.
11. **User Profile Page** (`/profile`) — Account overview and Argon2id password change form.
12. **Access Revocation Confirmation Modal** — Bootstrap confirmation modal on `share.html`.

## Project Documentation

- [THREATS.md](THREATS.md) — Threat model mapped to code mitigations and tests.
- [PROMPTS.md](PROMPTS.md) — 5 genuine dated AI development entries & corrections.
- [docs/SECURITY_TEST_REPORT.md](docs/SECURITY_TEST_REPORT.md) — Security test execution report (`ST-01` to `ST-13`).
- [docs/API.md](docs/API.md) — Endpoints, permissions, and HTTP status codes.
- [docs/DEPLOYMENT_AND_BACKUP.md](docs/DEPLOYMENT_AND_BACKUP.md) — Render/PostgreSQL deployment, `pg_dump` backups, and monitoring.
- [docs/ARCHITECTURE_AND_DEMO.md](docs/ARCHITECTURE_AND_DEMO.md) — Mermaid diagrams, 12-step demo script, and Viva Q&A.

## Local Setup & Verification

```powershell
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
copy .env.example .env
flask --app run.py db upgrade
pytest -v
ruff check vault_app tests run.py
bandit -r vault_app -ll
python run.py
```
