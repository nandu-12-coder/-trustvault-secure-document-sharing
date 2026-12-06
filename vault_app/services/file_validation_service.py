"""File extension, MIME type, filename, and magic-byte validation for TrustVault."""

import io
import zipfile
from pathlib import Path

from werkzeug.utils import secure_filename

ALLOWED_DOCUMENT_SPECS: dict[str, dict[str, object]] = {
    ".pdf": {
        "canonical_mime": "application/pdf",
        "accepted_mimes": {"application/pdf"},
    },
    ".png": {
        "canonical_mime": "image/png",
        "accepted_mimes": {"image/png"},
    },
    ".jpg": {
        "canonical_mime": "image/jpeg",
        "accepted_mimes": {"image/jpeg", "image/jpg"},
    },
    ".jpeg": {
        "canonical_mime": "image/jpeg",
        "accepted_mimes": {"image/jpeg", "image/jpg"},
    },
    ".txt": {
        "canonical_mime": "text/plain",
        "accepted_mimes": {"text/plain"},
    },
    ".csv": {
        "canonical_mime": "text/csv",
        "accepted_mimes": {"text/csv", "text/plain", "application/csv"},
    },
    ".docx": {
        "canonical_mime": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "accepted_mimes": {
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            "application/zip",
        },
    },
    ".xlsx": {
        "canonical_mime": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "accepted_mimes": {
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            "application/zip",
        },
    },
}


def _verify_office_zip(raw_bytes: bytes, required_prefix: str) -> bool:
    """Confirm OOXML container is a valid zip archive with expected internal layout."""
    if not raw_bytes.startswith(b"PK\x03\x04"):
        return False
    try:
        with zipfile.ZipFile(io.BytesIO(raw_bytes), "r") as zf:
            names = zf.namelist()
            return "[Content_Types].xml" in names and any(
                name.startswith(required_prefix) for name in names
            )
    except (zipfile.BadZipFile, OSError):
        return False


def _verify_magic_content(ext: str, raw_bytes: bytes) -> bool:
    """Inspect actual file bytes to defeat extension and MIME-type spoofing."""
    if ext == ".pdf":
        return raw_bytes.startswith(b"%PDF-")
    if ext == ".png":
        return raw_bytes.startswith(b"\x89PNG\r\n\x1a\n")
    if ext in {".jpg", ".jpeg"}:
        return raw_bytes.startswith(b"\xff\xd8\xff")
    if ext in {".txt", ".csv"}:
        if b"\x00" in raw_bytes:
            return False
        stripped_lower = raw_bytes.lstrip()[:32].lower()
        if stripped_lower.startswith((b"mz", b"\x7felf", b"<!doctype html", b"<html", b"<script")):
            return False
        try:
            raw_bytes.decode("utf-8")
            return True
        except UnicodeDecodeError:
            return False
    if ext == ".docx":
        return _verify_office_zip(raw_bytes, "word/")
    if ext == ".xlsx":
        return _verify_office_zip(raw_bytes, "xl/")
    return False


def nandini_validate_upload(
    raw_filename: str | None,
    declared_mime: str | None,
    raw_bytes: bytes,
    max_bytes: int,
) -> tuple[str | None, str | None, str | None]:
    """Validate uploaded filename, size, MIME type, and actual content bytes.

    Returns:
        (sanitized_filename, canonical_mime, None) when valid,
        or (None, None, error_message) when rejected.
    """
    if not raw_filename:
        return None, None, "No file was selected for upload."

    safe_name = secure_filename(Path(raw_filename).name)
    if not safe_name:
        return None, None, "Invalid filename."

    ext = Path(safe_name).suffix.lower()
    spec = ALLOWED_DOCUMENT_SPECS.get(ext)
    if spec is None:
        allowed_list = ", ".join(sorted(ALLOWED_DOCUMENT_SPECS.keys()))
        return None, None, f"Unsupported file type. Allowed extensions: {allowed_list}."

    if not raw_bytes:
        return None, None, "Uploaded file is empty."

    if len(raw_bytes) > max_bytes:
        max_mb = max_bytes // (1024 * 1024)
        return None, None, f"File exceeds the maximum allowed size of {max_mb} MB."

    normalized_mime = (declared_mime or "").split(";")[0].strip().lower()
    accepted_mimes: set[str] = spec["accepted_mimes"]  # type: ignore[assignment]
    if normalized_mime and normalized_mime not in accepted_mimes and normalized_mime != "application/octet-stream":
        return None, None, "Declared MIME type does not match the file extension."

    if not _verify_magic_content(ext, raw_bytes):
        return None, None, "File content signature does not match its declared extension."

    canonical_mime: str = spec["canonical_mime"]  # type: ignore[assignment]
    return safe_name, canonical_mime, None
