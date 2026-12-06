# TrustVault Security Test Report

**Execution Date:** 2026-12-05  
**Test Suite:** `pytest -v` (`29 passed in 29.53s`)  
**Static Quality & Security Scanners:** `ruff check vault_app tests run.py` (`All checks passed!`), `bandit -r vault_app -ll` (`No issues identified` across 2,044 LOC)

| Test ID | Attack / Verification Scenario | Expected Result | Actual Result | Status | Test Function Evidence |
|---|---|---|---|---|---|
| ST-01 | Unshared user / admin / anonymous probes document view, stream, download, API | Refused (`302`/`401`/`403`), `404` on unknown UUID | Refused across all routes & API | **PASS** | `test_g1_unauthorized_access_blocked_across_all_endpoints` |
| ST-02 | View-only recipient calls `/download` or non-inline `.docx` `/content` | `403 Forbidden`; `200` only after owner upgrades to `download` | `403` when `view`; `200` after upgrade | **PASS** | `test_g3_view_only_cannot_download_until_upgraded` |
| ST-03 | Recipient reuses old URLs & API immediately after owner revokes access | Every path returns `403` immediately; `no-store` headers set | All 5 paths return `403` immediately | **PASS** | `test_g2_and_g4_immediate_revocation_and_owner_only_revoke` |
| ST-04 | Concurrent download & revoke threads | Zero `200` responses after revocation completes | Only `200`/`403` during race; `403` after | **PASS** | `test_concurrent_revoke_and_download_never_leaks_after_revocation` |
| ST-05 | Non-owner / shared recipient tries share, permission change, revoke, delete | `403 Forbidden` | All blocked with `403` | **PASS** | `test_non_owner_and_recipient_cannot_manage_sharing`, `test_private_by_default_and_owner_only_delete_enforced` |
| ST-06 | Cross-document `share_id` tampering (`doc_a` + `share_b_id`) | `404 Not Found`; `share_b` unchanged | `404` returned; `share_b` intact | **PASS** | `test_cross_document_share_idor_and_csrf_on_mutations` |
| ST-07 | Duplicate active share, self-share, unknown user | `409` duplicate, `400` self, `404` unknown | Rejected with exact status codes | **PASS** | `test_owner_can_share_update_permission_and_block_duplicates` |
| ST-08 | Full lifecycle audit trail + hash-chain verify + deleted-doc persistence | Exact-once entries, chain valid, logs kept post-delete | 11 chained events, `valid == True` | **PASS** | `test_g5_exact_once_lifecycle_and_hash_chain_integrity` |
| ST-09 | ORM audit edit/delete + raw SQL row tamper & deletion | ORM raises `PermissionError`; chain check flags tampering | `PermissionError` raised; `valid == False` at tampered seq | **PASS** | `test_g5_append_only_orm_block_and_tamper_detection` |
| ST-10 | DB commit rollback during upload | Neither document nor phantom audit entry saved | Zero orphan records or logs | **PASS** | `test_owner_audit_scope_isolation_and_rollback_atomicity` |
| ST-11 | Spoofed `.exe` as `.pdf`, MIME mismatch, HTML in `.txt`, `>1MB` upload | Rejected; `413` on oversized upload | All rejected; `0` docs saved | **PASS** | `test_malicious_spoofed_and_oversized_uploads_rejected`, `test_mime_spoofing_and_ciphertext_tampering_caught` |
| ST-12 | Disk ciphertext alteration & path traversal `storage_key` | `ValueError` raised on decryption/path check | `ValueError` raised cleanly | **PASS** | `test_path_traversal_storage_key_rejected`, `test_mime_spoofing_and_ciphertext_tampering_caught` |
| ST-13 | Brute-force login, CSRF omission, open redirect, UA hijack, session expiry | Lockout + `429`, `400` CSRF, safe redirect, `302` logout | All enforced as expected | **PASS** | `test_stage2_auth.py` (7 tests), `test_session_strong_protection_blocks_user_agent_hijack_and_expiry` |
