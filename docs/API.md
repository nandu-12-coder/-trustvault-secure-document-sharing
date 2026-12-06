# TrustVault Endpoint & API Reference

All state-changing POST endpoints require a valid CSRF token (`csrf_token`) and an authenticated server-side session cookie (`HttpOnly`, `SameSite=Lax`). All document access endpoints enforce `nandini_validate_access()` on the live database and return `Cache-Control: no-store, no-cache, must-revalidate, max-age=0, private`.

## Health & Metadata

| Endpoint | Method | Auth | Permission | Responses |
|---|---|---|---|---|
| `/` | `GET` | None | Public | `200` JSON service status |
| `/health` | `GET` | None | Public | `200` DB connected / `503` DB unavailable |

## Authentication & Sessions

| Endpoint | Method | Auth | Request Fields | Responses |
|---|---|---|---|---|
| `/register` | `GET`, `POST` | None (rate-limited `10/min`) | `full_name`, `email`, `password`, `confirm_password`, `csrf_token` | `302` to `/login` on success, `200` validation errors, `400` CSRF, `429` rate limit |
| `/login` | `GET`, `POST` | None (rate-limited `10/min`) | `email`, `password`, `csrf_token`, optional relative `?next=` | `302` to `/dashboard` (or safe `?next=`), `200` generic/lockout error, `400` CSRF, `429` rate limit |
| `/logout` | `POST` | Required | `csrf_token` | `302` to `/login`, clears session; `400` without CSRF |
| `/dashboard` | `GET` | Required | — | `200` HTML summary of owned docs, shared docs, recent activity |

## Document Management

| Endpoint | Method | Auth | Permission | Responses |
|---|---|---|---|---|
| `/documents/upload` | `GET`, `POST` | Required | Any authenticated user | `302` to document detail; `200` validation error; `413` oversized (`>MAX_UPLOAD_MB`) |
| `/documents/mine` | `GET` | Required | Owner (`owner_id == current_user.id`) | `200` paginated HTML list (`?page=N`) |
| `/documents/shared` | `GET` | Required | Active recipient (`is_active == True`) | `200` paginated HTML list (`?page=N`) |
| `/documents/<doc_id>` | `GET` | Required | Owner or active share (`view`/`download`) | `200` metadata page, `403` unauthorized, `404` missing |
| `/documents/<doc_id>/view` | `GET` | Required | Owner or active share (`view`/`download`) | `200` preview page (writes 1 `document_view` log), `403`, `404` |
| `/documents/<doc_id>/content` | `GET` | Required | Owner or active share (`view`/`download`), inline MIME only | `200` inline decrypted bytes, `403` unauthorized or non-inline Office file, `404` |
| `/documents/<doc_id>/download` | `GET` | Required | Owner or active `download` share | `200` decrypted attachment (writes 1 `document_download` log), `403` for `view`-only/outsider/revoked |
| `/documents/<doc_id>/delete` | `POST` | Required | Owner or Admin (**G4**) | `302` to `/documents/mine` (removes file + preserves audit log), `403`, `404` |
| `/api/documents/<doc_id>` | `GET` | Required (`401` JSON if anon) | Owner or active share (`view`/`download`) | `200` JSON metadata (`id`, `title`, `original_filename`, `mime_type`, `file_size`, `sha256_checksum`, `access_level`), `403`, `404` |

## Sharing & Immediate Revocation

| Endpoint | Method | Auth | Permission | Responses |
|---|---|---|---|---|
| `/api/users/search?q=<email>` | `GET` | Required (`401` JSON if anon) | Any authenticated user | `200` JSON `{"users": [{"id", "full_name", "email"}]}` (excludes self, min 2 chars) |
| `/documents/<doc_id>/share` | `GET`, `POST` | Required | Owner only (**G4**) | `200`/`302` share page/grant, `400` self-share/bad perm, `403` non-owner, `404`, `409` duplicate active share |
| `/documents/<doc_id>/shares/<share_id>/permission` | `POST` | Required | Owner only (**G4**) | `302` updated (`view`/`download`), `403` non-owner, `404` cross-doc or missing share |
| `/documents/<doc_id>/shares/<share_id>/revoke` | `POST` | Required | Owner or Admin (**G2**, **G4**) | `302` immediately revokes (`is_active=False`), `403` non-owner, `404` |

## Append-Only Audit Trail

| Endpoint | Method | Auth | Permission | Responses |
|---|---|---|---|---|
| `/audit` | `GET` | Required | Owner (own docs + logins) or Admin (all + chain status) | `200` paginated HTML audit log |
| `/documents/<doc_id>/audit` | `GET` | Required | Owner of `doc_id` or Admin | `200` document audit history, `403` non-owner, `404` |
| `/api/audit/verify` | `GET` | Required (`401` JSON if anon) | Admin only | `200` `{"valid": true, "total_events": N, ...}` or `409` if tampering detected; `403` non-admin |
