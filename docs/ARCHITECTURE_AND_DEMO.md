# TrustVault Architecture, Diagrams, Demo Script & Viva Guide

## 1. System Architecture Diagram

```mermaid
flowchart LR
    Browser["User Browser / Incognito"] -->|HTTPS + CSRF + HttpOnly Cookie| Proxy["Reverse Proxy (Render TLS)"]
    Proxy --> FlaskApp["Flask App Factory (create_nandini_vault_app)"]
    FlaskApp --> SessionGuard["before_request Session Binding & Timeout"]
    SessionGuard --> Routes["Blueprints: health, auth, documents, shares, audit"]
    Routes --> AccessGuard["nandini_validate_access() (Live DB Check)"]
    AccessGuard --> Storage["Fernet Storage Service (private_storage/*.enc)"]
    AccessGuard --> Audit["Append-Only Hash-Chained Audit Service"]
    Routes --> PG[("PostgreSQL Database")]
    Audit --> PG
```

## 2. Database Entity-Relationship (ER) Diagram

```mermaid
erDiagram
    USERS ||--o{ DOCUMENTS : owns
    USERS ||--o{ DOCUMENT_SHARES : receives
    USERS ||--o{ DOCUMENT_SHARES : grants
    DOCUMENTS ||--o{ DOCUMENT_SHARES : shared_via
    USERS ||--o{ AUDIT_LOGS : triggers

    USERS {
        string id PK
        string full_name
        string email UK
        string password_hash
        string role
        boolean is_active
        int failed_login_attempts
        datetime locked_until
    }
    DOCUMENTS {
        string id PK
        string owner_id FK
        string title
        string original_filename
        string storage_key UK
        string mime_type
        bigint file_size
        string sha256_checksum
        boolean is_encrypted
    }
    DOCUMENT_SHARES {
        string id PK
        string document_id FK
        string shared_with_user_id FK
        string granted_by_user_id FK
        string permission
        boolean is_active
        datetime revoked_at
    }
    AUDIT_LOGS {
        string id PK
        int sequence_number UK
        string actor_id FK
        string action
        string document_id
        string document_owner_id
        text details_json
        string previous_hash
        string event_hash UK
    }
```

## 3. Access & Immediate Revocation Workflow

```mermaid
sequenceDiagram
    participant Owner as Alice (Owner)
    participant Server as TrustVault Server
    participant DB as PostgreSQL
    participant Colleague as Bob (Recipient)

    Owner->>Server: POST /documents/{id}/share (Bob, view)
    Server->>DB: Insert active share + document_share audit
    Colleague->>Server: GET /documents/{id}/view
    Server->>DB: nandini_validate_access() -> active view share
    Server-->>Colleague: 200 Preview (Cache-Control: no-store)
    Colleague->>Server: GET /documents/{id}/download
    Server->>DB: nandini_validate_access(download) -> denied
    Server-->>Colleague: 403 Forbidden + unauthorized_access audit
    Owner->>Server: POST /documents/{id}/shares/{sid}/revoke
    Server->>DB: is_active=False, revoked_at=now + share_revoked audit
    Colleague->>Server: GET /documents/{id}/view (saved URL)
    Server->>DB: nandini_validate_access() -> no active share
    Server-->>Colleague: 403 Forbidden immediately
```

---

## 4. Live 12-Step Evaluation Demonstration Script

1. **Register User A (Owner)** (`alice@example.com`) and **User B (Colleague)** (`bob@example.com`) in separate browser windows/incognito sessions.
2. **Sign in as User A** and upload a confidential PDF (`confidential_plan.pdf`) on `/documents/upload`.
3. **Verify private by default (G1):** Copy the document URL `/documents/<doc_id>/view` and `/api/documents/<doc_id>`. Paste them into User B's browser -> verify **403 Access Denied**.
4. **Share with View permission:** User A opens **Manage Sharing**, searches `bob@example.com`, and grants `View Only`.
5. **Test View vs Download (G3):** User B opens **Shared With Me**, views the document on `/documents/<doc_id>/view` (`200`), then manually edits the URL to `/documents/<doc_id>/download` -> verify **403 Access Denied**.
6. **Upgrade to Download:** User A updates User B's permission to `Download` and clicks Save.
7. **Test Download:** User B clicks **Download** (or visits `/documents/<doc_id>/download`) -> file downloads cleanly and matches original SHA-256.
8. **Revoke Access (G2):** User A clicks **Revoke** and confirms in the **Access Revocation Confirmation Modal**.
9. **Replay Saved URLs Immediately:** User B hits Back / refreshes `/documents/<doc_id>/view`, `/documents/<doc_id>/download`, and `/api/documents/<doc_id>` -> **403 Access Denied immediately** on every endpoint.
10. **Verify Owner-Only Controls (G4):** Attempt `/documents/<doc_id>/share` or `/delete` while signed in as User B -> **403 Access Denied**.
11. **Inspect Audit Trail (G5):** User A opens `/audit` and `/documents/<doc_id>/audit` -> verify consecutive entries (`login_success`, `document_upload`, `document_share`, `document_view`, `unauthorized_access`, `permission_update`, `document_download`, `share_revoked`, `unauthorized_access`).
12. **Demonstrate Tamper Detection (Isolated Test Copy):** Run `pytest -k test_g5_append_only_orm_block_and_tamper_detection -v` to show ORM edit/delete blocking and raw-SQL tamper detection catching a modified row immediately.

---

## 5. Viva Questions & Answers (Quick Prep)

- **Q1: Why isn't hiding the Download button in HTML enough?**
  - Anyone can type `/documents/<doc_id>/download` or use `curl`/DevTools. TrustVault calls `nandini_validate_access(doc_id, current_user, required_action="download")` on the server before decrypting or streaming any byte.
- **Q2: How does immediate revocation work without waiting for a token to expire?**
  - TrustVault never uses long-lived signed download tokens or cached authorization decisions. Every view, stream, download, and API request checks `document_shares.is_active == True` live in PostgreSQL and sends `Cache-Control: no-store`.
- **Q3: How are uploaded files protected even if someone sees the folder?**
  - Files are stored outside `static/` inside `private_storage/` under random `<uuid>.enc` filenames and encrypted with Fernet authenticated encryption using `TRUSTVAULT_ENCRYPTION_KEY` from environment variables.
- **Q4: How do you prove the audit log has not been edited?**
  - Each `NandiniAuditLog` row includes a monotonic `sequence_number`, `previous_hash`, and SHA-256 `event_hash` over canonical fields. ORM `before_update`/`before_delete` hooks block app edits, and `verify_nandini_audit_chain()` recomputes every hash from sequence `1` upward to catch any gap or alteration.
- **Q5: What happens to audit logs if the owner deletes a document?**
  - `NandiniAuditLog.document_id` intentionally has no cascading foreign key (`ON DELETE CASCADE`), so deleting a document writes a `document_delete` entry while keeping every prior record and hash link intact.
