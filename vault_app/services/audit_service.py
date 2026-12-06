"""Append-only, hash-chained audit logging and tamper-detection service (G5)."""

import hashlib
import json
from datetime import datetime

from flask import has_request_context, request
from sqlalchemy import event

from vault_app.extensions import db
from vault_app.models.audit_log import NandiniAuditLog
from vault_app.models.user import ensure_utc, utc_now

GENESIS_HASH = "0" * 64


@event.listens_for(NandiniAuditLog, "before_update")
def _block_audit_update(_mapper, _connection, _target) -> None:
    """Enforce append-only immutability at the ORM layer."""
    raise PermissionError("Audit log entries are append-only and cannot be modified.")


@event.listens_for(NandiniAuditLog, "before_delete")
def _block_audit_delete(_mapper, _connection, _target) -> None:
    """Enforce append-only immutability at the ORM layer."""
    raise PermissionError("Audit log entries are append-only and cannot be deleted.")


def compute_nandini_event_hash(
    sequence_number: int,
    actor_id: str | None,
    action: str,
    document_id: str | None,
    document_owner_id: str | None,
    created_at: datetime,
    details_json: str,
    ip_address: str | None,
    previous_hash: str,
) -> str:
    """Compute deterministic SHA-256 digest linking this event to the previous event."""
    normalized_ts = ensure_utc(created_at).isoformat()  # type: ignore[union-attr]
    canonical_payload = json.dumps(
        {
            "sequence_number": sequence_number,
            "actor_id": actor_id or "",
            "action": action,
            "document_id": document_id or "",
            "document_owner_id": document_owner_id or "",
            "created_at": normalized_ts,
            "details_json": details_json,
            "ip_address": ip_address or "",
            "previous_hash": previous_hash,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical_payload.encode("utf-8")).hexdigest()


def _resolve_client_ip() -> str | None:
    """Safely read request IP address when executing inside a Flask HTTP request."""
    if not has_request_context():
        return None
    forwarded = request.headers.get("X-Forwarded-For", "").split(",")[0].strip()
    return (forwarded or request.remote_addr or "")[:45] or None


def record_nandini_audit_event(
    action: str,
    actor_id: str | None = None,
    document_id: str | None = None,
    document_owner_id: str | None = None,
    details: dict | None = None,
    auto_commit: bool = True,
) -> NandiniAuditLog:
    """Append a single hash-chained audit record.

    Pass auto_commit=False when calling inside an open business transaction so
    the domain change and audit entry commit or roll back atomically (exact-once).
    """
    last_entry = (
        NandiniAuditLog.query.order_by(NandiniAuditLog.sequence_number.desc())
        .with_for_update()
        .first()
    )
    next_seq = (last_entry.sequence_number + 1) if last_entry is not None else 1
    prev_hash = last_entry.event_hash if last_entry is not None else GENESIS_HASH

    now = utc_now()
    details_json = json.dumps(details or {}, sort_keys=True, separators=(",", ":"))
    ip_address = _resolve_client_ip()

    event_hash = compute_nandini_event_hash(
        sequence_number=next_seq,
        actor_id=actor_id,
        action=action,
        document_id=document_id,
        document_owner_id=document_owner_id,
        created_at=now,
        details_json=details_json,
        ip_address=ip_address,
        previous_hash=prev_hash,
    )

    entry = NandiniAuditLog(
        sequence_number=next_seq,
        actor_id=actor_id,
        action=action,
        document_id=document_id,
        document_owner_id=document_owner_id,
        details_json=details_json,
        ip_address=ip_address,
        created_at=now,
        previous_hash=prev_hash,
        event_hash=event_hash,
    )
    db.session.add(entry)
    if auto_commit:
        db.session.commit()
    return entry


def verify_nandini_audit_chain() -> dict[str, object]:
    """Verify sequence continuity and SHA-256 hash chain across all audit logs."""
    rows = NandiniAuditLog.query.order_by(NandiniAuditLog.sequence_number.asc()).all()
    expected_seq = 1
    expected_prev_hash = GENESIS_HASH

    for row in rows:
        if row.sequence_number != expected_seq:
            return {
                "valid": False,
                "total_events": len(rows),
                "broken_sequence": expected_seq,
                "reason": f"Sequence gap detected: expected #{expected_seq}, found #{row.sequence_number}.",
            }
        if row.previous_hash != expected_prev_hash:
            return {
                "valid": False,
                "total_events": len(rows),
                "broken_sequence": row.sequence_number,
                "reason": f"Previous-hash link broken at sequence #{row.sequence_number}.",
            }
        recomputed = compute_nandini_event_hash(
            sequence_number=row.sequence_number,
            actor_id=row.actor_id,
            action=row.action,
            document_id=row.document_id,
            document_owner_id=row.document_owner_id,
            created_at=row.created_at,
            details_json=row.details_json,
            ip_address=row.ip_address,
            previous_hash=row.previous_hash,
        )
        if row.event_hash != recomputed:
            return {
                "valid": False,
                "total_events": len(rows),
                "broken_sequence": row.sequence_number,
                "reason": f"Event hash mismatch (tampering detected) at sequence #{row.sequence_number}.",
            }
        expected_seq += 1
        expected_prev_hash = row.event_hash

    return {
        "valid": True,
        "total_events": len(rows),
        "broken_sequence": None,
        "reason": None,
    }
