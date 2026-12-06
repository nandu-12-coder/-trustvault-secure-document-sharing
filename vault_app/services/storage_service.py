"""Encrypted private file storage service for TrustVault."""

import hashlib
import uuid
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken
from flask import current_app


def _get_fernet() -> Fernet:
    """Build a Fernet instance from the configured environment encryption key."""
    key = current_app.config["TRUSTVAULT_ENCRYPTION_KEY"]
    key_bytes = key.encode("utf-8") if isinstance(key, str) else key
    return Fernet(key_bytes)


def resolve_private_path(storage_key: str) -> Path:
    """Resolve an internal storage key safely inside TRUSTVAULT_STORAGE_DIR.

    Rejects any path traversal attempts or unexpected nested directory components.
    """
    if not storage_key or "/" in storage_key or "\\" in storage_key or ".." in storage_key:
        raise ValueError("Invalid storage key.")

    base_dir = Path(current_app.config["TRUSTVAULT_STORAGE_DIR"]).resolve()
    candidate = (base_dir / storage_key).resolve()
    if candidate.parent != base_dir or not candidate.is_relative_to(base_dir):
        raise ValueError("Resolved file path escapes private storage directory.")
    return candidate


def encrypt_and_store_file(raw_bytes: bytes) -> tuple[str, str]:
    """Compute SHA-256 checksum, encrypt file bytes at rest, and write to private storage.

    Returns:
        (storage_key, sha256_hex)
    """
    sha256_hex = hashlib.sha256(raw_bytes).hexdigest()
    storage_key = f"{uuid.uuid4().hex}.enc"
    target_path = resolve_private_path(storage_key)

    encrypted_bytes = _get_fernet().encrypt(raw_bytes)
    target_path.write_bytes(encrypted_bytes)
    return storage_key, sha256_hex


def read_and_decrypt_file(storage_key: str, expected_sha256: str | None = None) -> bytes:
    """Read encrypted bytes from private storage, decrypt, and verify SHA-256 integrity."""
    target_path = resolve_private_path(storage_key)
    if not target_path.is_file():
        raise FileNotFoundError("Encrypted document payload is missing from private storage.")

    ciphertext = target_path.read_bytes()
    try:
        plaintext = _get_fernet().decrypt(ciphertext)
    except InvalidToken as exc:
        raise ValueError("Document decryption failed or ciphertext was tampered with.") from exc

    if expected_sha256 is not None:
        actual_sha256 = hashlib.sha256(plaintext).hexdigest()
        if actual_sha256 != expected_sha256:
            raise ValueError("Document integrity check failed: SHA-256 mismatch.")

    return plaintext


def remove_stored_file(storage_key: str) -> None:
    """Delete an encrypted document file from private storage if present."""
    try:
        target_path = resolve_private_path(storage_key)
    except ValueError:
        return
    if target_path.is_file():
        target_path.unlink()
