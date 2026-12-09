"""Zero-dependency file upload security validation, magic-byte inspection, and path confinement."""

from __future__ import annotations

import csv
import hashlib
import io
import os
import re
import uuid
import zipfile
from dataclasses import dataclass
from pathlib import Path

from app.core.exceptions import ValidationFailedError

ALLOWED_EXTENSIONS: frozenset[str] = frozenset({".pdf", ".docx", ".txt", ".csv"})
ALLOWED_CONFIDENTIALITY_LEVELS: frozenset[str] = frozenset(
    {"public", "internal", "confidential", "restricted"}
)
CANONICAL_MIME_BY_EXT: dict[str, str] = {
    ".pdf": "application/pdf",
    ".docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    ".txt": "text/plain",
    ".csv": "text/csv",
}

# Defensive caps against DOCX/ZIP bomb decompression attacks
MAX_DOCX_UNCOMPRESSED_BYTES = 100 * 1024 * 1024  # 100 MiB
MAX_DOCX_COMPRESSION_RATIO = 100.0
MAX_DOCX_ENTRIES = 1000

_UNSAFE_FILENAME_CHARS = re.compile(r"[^A-Za-z0-9._ -]+")


@dataclass(frozen=True)
class ValidatedFileInfo:
    """Verified metadata produced after passing extension, size, and magic-byte checks."""

    sanitized_filename: str
    extension: str
    canonical_mime_type: str
    file_size_bytes: int
    sha256_hash: str


def compute_sha256(content: bytes) -> str:
    """Compute lowercase SHA-256 hex digest for per-tenant duplicate detection."""
    return hashlib.sha256(content).hexdigest()


def sanitize_display_filename(raw_filename: str) -> str:
    """Strip path traversal segments and unsafe characters from user-supplied filenames."""
    base = Path(raw_filename.replace("\\", "/")).name.strip()
    base = _UNSAFE_FILENAME_CHARS.sub("_", base).strip(". ")
    if not base:
        raise ValidationFailedError("Uploaded filename is empty or invalid.")
    return base[:255]


def _validate_pdf_bytes(content: bytes) -> None:
    if not content.startswith(b"%PDF-"):
        raise ValidationFailedError(
            "File signature mismatch: uploaded .pdf does not begin with a valid %PDF- header."
        )
    if b"%%EOF" not in content[-4096:] and b"%%EOF" not in content:
        raise ValidationFailedError("Malformed PDF file: missing %%EOF trailer.")


def _validate_docx_bytes(content: bytes) -> None:
    if not content.startswith(b"PK\x03\x04"):
        raise ValidationFailedError(
            "File signature mismatch: uploaded .docx is not a valid OpenXML archive."
        )
    try:
        with zipfile.ZipFile(io.BytesIO(content), "r") as zf:
            infos = zf.infolist()
            if len(infos) > MAX_DOCX_ENTRIES:
                raise ValidationFailedError("DOCX archive exceeds maximum allowed entry count.")

            names = {info.filename for info in infos}
            if "[Content_Types].xml" not in names or "word/document.xml" not in names:
                raise ValidationFailedError(
                    "Invalid DOCX archive: missing required WordprocessingML structure."
                )

            total_uncompressed = sum(info.file_size for info in infos)
            if total_uncompressed > MAX_DOCX_UNCOMPRESSED_BYTES:
                raise ValidationFailedError(
                    "DOCX archive exceeds safe decompressed size limit (potential ZIP bomb)."
                )
            compressed_size = max(1, len(content))
            if (total_uncompressed / compressed_size) > MAX_DOCX_COMPRESSION_RATIO:
                raise ValidationFailedError(
                    "DOCX archive compression ratio exceeds safe threshold (potential ZIP bomb)."
                )
    except zipfile.BadZipFile as exc:
        raise ValidationFailedError("Corrupted or invalid DOCX archive.") from exc


def _validate_text_or_csv_bytes(content: bytes, extension: str) -> None:
    if b"\x00" in content:
        raise ValidationFailedError(
            f"Binary data (null bytes) detected inside uploaded {extension} file."
        )
    try:
        decoded = content.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise ValidationFailedError(
            f"Uploaded {extension} file must be valid UTF-8 encoded text."
        ) from exc

    if not decoded.strip():
        raise ValidationFailedError(f"Uploaded {extension} file contains no readable text.")

    if extension == ".csv":
        try:
            reader = csv.reader(io.StringIO(decoded))
            rows = [row for row in reader if any(cell.strip() for cell in row)]
        except csv.Error as exc:
            raise ValidationFailedError("Uploaded .csv file has malformed CSV syntax.") from exc
        if not rows:
            raise ValidationFailedError("Uploaded .csv file has no non-empty rows.")


def validate_uploaded_file_bytes(
    *,
    filename: str,
    content: bytes,
    max_size_bytes: int,
    allowed_extensions: set[str] | frozenset[str] = ALLOWED_EXTENSIONS,
) -> ValidatedFileInfo:
    """Validate filename, extension, size cap, and true magic-byte file content."""
    sanitized = sanitize_display_filename(filename)
    ext = Path(sanitized).suffix.lower()
    if ext not in allowed_extensions:
        raise ValidationFailedError(
            f"Unsupported file type '{ext or 'none'}'. Allowed: {', '.join(sorted(allowed_extensions))}."
        )

    size = len(content)
    if size <= 0:
        raise ValidationFailedError("Uploaded file is empty.")
    if size > max_size_bytes:
        max_mb = round(max_size_bytes / (1024 * 1024), 2)
        raise ValidationFailedError(f"File exceeds maximum allowed size of {max_mb} MB.")

    if ext == ".pdf":
        _validate_pdf_bytes(content)
    elif ext == ".docx":
        _validate_docx_bytes(content)
    elif ext in {".txt", ".csv"}:
        _validate_text_or_csv_bytes(content, ext)

    return ValidatedFileInfo(
        sanitized_filename=sanitized,
        extension=ext,
        canonical_mime_type=CANONICAL_MIME_BY_EXT[ext],
        file_size_bytes=size,
        sha256_hash=compute_sha256(content),
    )


def resolve_confined_storage_path(
    base_dir: Path,
    org_id: uuid.UUID,
    document_id: uuid.UUID,
    extension: str,
) -> Path:
    """Build and verify a path-traversal-proof storage path strictly inside base_dir/org_id."""
    if extension not in ALLOWED_EXTENSIONS:
        raise ValidationFailedError("Invalid storage file extension.")

    resolved_base = base_dir.resolve()
    tenant_dir = (resolved_base / str(org_id)).resolve()
    target = (tenant_dir / f"{document_id}{extension}").resolve()

    base_prefix = str(resolved_base) + os.sep
    if not str(target).startswith(base_prefix):
        raise ValidationFailedError("Resolved storage path escapes allowed base directory.")
    return target


def verify_existing_storage_path(base_dir: Path, stored_path: str) -> Path:
    """Verify an existing stored file path remains strictly confined inside base_dir."""
    resolved_base = base_dir.resolve()
    resolved_target = Path(stored_path).resolve()
    base_prefix = str(resolved_base) + os.sep
    if not str(resolved_target).startswith(base_prefix):
        raise ValidationFailedError("Stored file path violates storage confinement boundary.")
    return resolved_target
