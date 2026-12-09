"""Phase 7 Automated Tests: Magic-Byte Upload Security, ZIP-Bomb Defense, Path Confinement & Storage."""

from __future__ import annotations

import ast
import io
import sys
import tempfile
import unittest
import uuid
import zipfile
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
BACKEND_ROOT = PROJECT_ROOT / "backend"
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from app.core.exceptions import ValidationFailedError  # noqa: E402
from app.core.file_security import (  # noqa: E402
    compute_sha256,
    sanitize_display_filename,
    validate_uploaded_file_bytes,
    verify_existing_storage_path,
)
from app.services.storage_service import LocalTenantStorageService  # noqa: E402


def _build_minimal_valid_docx() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", "<Types></Types>")
        zf.writestr("word/document.xml", "<w:document><w:body><w:p>HR Policy</w:p></w:body></w:document>")
    return buf.getvalue()


def _build_zip_bomb_docx() -> bytes:
    """Create a tiny compressed archive whose uncompressed ratio exceeds 100x."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", "<Types></Types>")
        zf.writestr("word/document.xml", "A" * (2 * 1024 * 1024))  # 2 MiB of 'A' compresses to ~2 KiB (>1000x ratio)
    return buf.getvalue()


class TestPhase7DocumentSecurity(unittest.TestCase):
    """Verify secure file upload validation, attack rejection, SHA-256 dedup, and confined disk storage."""

    def test_valid_pdf_docx_txt_csv_pass_validation_with_sha256(self) -> None:
        max_size = 5 * 1024 * 1024

        pdf_bytes = b"%PDF-1.7\n1 0 obj\n<<>>\nendobj\n%%EOF\n"
        pdf_info = validate_uploaded_file_bytes(
            filename="Employee Handbook 2026.pdf", content=pdf_bytes, max_size_bytes=max_size
        )
        self.assertEqual(pdf_info.extension, ".pdf")
        self.assertEqual(pdf_info.canonical_mime_type, "application/pdf")
        self.assertEqual(pdf_info.sha256_hash, compute_sha256(pdf_bytes))

        docx_bytes = _build_minimal_valid_docx()
        docx_info = validate_uploaded_file_bytes(
            filename="policy.docx", content=docx_bytes, max_size_bytes=max_size
        )
        self.assertEqual(docx_info.extension, ".docx")
        self.assertIn("wordprocessingml", docx_info.canonical_mime_type)

        txt_bytes = b"Employees are eligible for 15 days of annual leave."
        txt_info = validate_uploaded_file_bytes(
            filename="leave_policy.txt", content=txt_bytes, max_size_bytes=max_size
        )
        self.assertEqual(txt_info.canonical_mime_type, "text/plain")

        csv_bytes = b"department,annual_leave_days\nEngineering,15\nFinance,15\n"
        csv_info = validate_uploaded_file_bytes(
            filename="benefits.csv", content=csv_bytes, max_size_bytes=max_size
        )
        self.assertEqual(csv_info.canonical_mime_type, "text/csv")

    def test_malicious_file_upload_attacks_are_blocked(self) -> None:
        max_size = 1024 * 1024

        # 1. Renamed Windows PE executable disguised as .pdf
        with self.assertRaises(ValidationFailedError):
            validate_uploaded_file_bytes(
                filename="salaries.pdf",
                content=b"MZ\x90\x00\x03\x00\x00\x00This program cannot be run in DOS mode",
                max_size_bytes=max_size,
            )

        # 2. Disallowed extension (.html / .exe / .sh)
        for bad_name in ("xss.html", "malware.exe", "script.sh"):
            with self.assertRaises(ValidationFailedError):
                validate_uploaded_file_bytes(
                    filename=bad_name, content=b"<html><script>alert(1)</script></html>", max_size_bytes=max_size
                )

        # 3. Non-DOCX ZIP disguised as .docx
        fake_zip = io.BytesIO()
        with zipfile.ZipFile(fake_zip, "w") as zf:
            zf.writestr("evil.sh", "rm -rf /")
        with self.assertRaises(ValidationFailedError):
            validate_uploaded_file_bytes(
                filename="fake.docx", content=fake_zip.getvalue(), max_size_bytes=max_size
            )

        # 4. ZIP bomb disguised as valid .docx
        with self.assertRaises(ValidationFailedError):
            validate_uploaded_file_bytes(
                filename="bomb.docx", content=_build_zip_bomb_docx(), max_size_bytes=max_size
            )

        # 5. Binary null bytes inside .txt
        with self.assertRaises(ValidationFailedError):
            validate_uploaded_file_bytes(
                filename="notes.txt", content=b"hello\x00world", max_size_bytes=max_size
            )

        # 6. Oversized file rejected
        with self.assertRaises(ValidationFailedError):
            validate_uploaded_file_bytes(
                filename="huge.txt", content=b"A" * 2048, max_size_bytes=1024
            )

        # 7. Empty file rejected
        with self.assertRaises(ValidationFailedError):
            validate_uploaded_file_bytes(filename="empty.txt", content=b"", max_size_bytes=max_size)

    def test_filename_sanitization_and_storage_path_confinement(self) -> None:
        self.assertEqual(sanitize_display_filename("../../etc/passwd.pdf"), "passwd.pdf")
        self.assertEqual(sanitize_display_filename("..\\..\\windows\\win.txt"), "win.txt")

        with tempfile.TemporaryDirectory() as tmpdir:
            storage = LocalTenantStorageService(tmpdir)
            org_id = uuid.uuid4()
            doc_id = uuid.uuid4()
            payload = b"%PDF-1.7\nSecure tenant document\n%%EOF\n"

            saved_path = storage.save_document(
                org_id=org_id, document_id=doc_id, extension=".pdf", content=payload
            )
            self.assertTrue(saved_path.is_file())
            self.assertIn(str(org_id), str(saved_path))
            self.assertEqual(storage.read_document(str(saved_path)), payload)

            # Attempt to escape base storage directory MUST raise ValidationFailedError
            outside_path = str(Path(tmpdir).resolve().parent / "escaped.pdf")
            with self.assertRaises(ValidationFailedError):
                verify_existing_storage_path(storage.base_dir, outside_path)
            with self.assertRaises(ValidationFailedError):
                storage.read_document(outside_path)

            # Cleanup delete removes confined file cleanly
            self.assertTrue(storage.delete_document(str(saved_path)))
            self.assertFalse(saved_path.exists())

    def test_all_phase7_modules_parse_cleanly_and_mount_documents_router(self) -> None:
        phase7_files = (
            BACKEND_ROOT / "app" / "core" / "file_security.py",
            BACKEND_ROOT / "app" / "services" / "storage_service.py",
            BACKEND_ROOT / "app" / "schemas" / "documents.py",
            BACKEND_ROOT / "app" / "services" / "document_service.py",
            BACKEND_ROOT / "app" / "api" / "v1" / "documents.py",
            BACKEND_ROOT / "app" / "api" / "v1" / "router.py",
        )
        for py_file in phase7_files:
            self.assertTrue(py_file.is_file(), f"Missing Phase 7 file: {py_file}")
            ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))

        router_src = (BACKEND_ROOT / "app" / "api" / "v1" / "router.py").read_text(encoding="utf-8")
        self.assertIn("api_router.include_router(documents.router)", router_src)

        docs_api_src = (BACKEND_ROOT / "app" / "api" / "v1" / "documents.py").read_text(encoding="utf-8")
        self.assertIn('"Content-Security-Policy": "sandbox"', docs_api_src)
        self.assertIn("get_tenant_db_session", docs_api_src)


if __name__ == "__main__":
    unittest.main()
