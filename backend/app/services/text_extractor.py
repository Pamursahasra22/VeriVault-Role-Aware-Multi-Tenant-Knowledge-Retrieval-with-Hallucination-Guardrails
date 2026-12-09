"""Structured text extraction for PDF, DOCX, TXT, and CSV documents preserving page/section context."""

from __future__ import annotations

import csv
import io
import xml.etree.ElementTree as ET
import zipfile
from dataclasses import dataclass
from pathlib import Path

from app.core.exceptions import ValidationFailedError


@dataclass(frozen=True)
class ExtractedPage:
    """Single logical page or section extracted from a document."""

    page_number: int | None
    text: str
    section_title: str | None = None


@dataclass(frozen=True)
class ExtractionResult:
    """Structured output of extracting text from a validated document file."""

    extension: str
    pages: tuple[ExtractedPage, ...]
    total_characters: int


def _extract_pdf(content: bytes) -> list[ExtractedPage]:
    try:
        import fitz  # PyMuPDF
    except ImportError as exc:
        raise RuntimeError(
            "PyMuPDF (pymupdf) is required to extract text from PDF files."
        ) from exc

    pages: list[ExtractedPage] = []
    try:
        with fitz.open(stream=content, filetype="pdf") as pdf_doc:
            if pdf_doc.is_encrypted:
                raise ValidationFailedError("Encrypted PDF documents cannot be indexed.")
            for idx, page in enumerate(pdf_doc, start=1):
                page_text = page.get_text("text").strip()
                if page_text:
                    pages.append(ExtractedPage(page_number=idx, text=page_text))
    except ValidationFailedError:
        raise
    except Exception as exc:
        raise ValidationFailedError(f"Failed to parse PDF document: {exc}") from exc

    if not pages:
        raise ValidationFailedError(
            "No extractable text found in PDF (scanned image-only PDFs require OCR)."
        )
    return pages


def _extract_docx_stdlib_xml(content: bytes) -> list[ExtractedPage]:
    """Safe zero-dependency WordprocessingML XML extractor (ET does not resolve external entities)."""
    paragraphs: list[str] = []
    try:
        with zipfile.ZipFile(io.BytesIO(content), "r") as zf:
            xml_bytes = zf.read("word/document.xml")
        root = ET.fromstring(xml_bytes)
        w_ns = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"

        for p_elem in root.iter(f"{w_ns}p"):
            runs = [t.text for t in p_elem.iter(f"{w_ns}t") if t.text]
            line = "".join(runs).strip()
            if line:
                paragraphs.append(line)
    except Exception as exc:
        raise ValidationFailedError(f"Failed to parse DOCX archive: {exc}") from exc

    combined = "\n\n".join(paragraphs).strip()
    if not combined:
        raise ValidationFailedError("DOCX document contains no readable text.")
    return [ExtractedPage(page_number=1, text=combined)]


def _extract_docx(content: bytes) -> list[ExtractedPage]:
    try:
        import docx  # python-docx
    except ImportError:
        return _extract_docx_stdlib_xml(content)

    try:
        document = docx.Document(io.BytesIO(content))
    except Exception as exc:
        raise ValidationFailedError(f"Failed to parse DOCX document: {exc}") from exc

    blocks: list[str] = []
    for para in document.paragraphs:
        text = para.text.strip()
        if text:
            blocks.append(text)

    for table in document.tables:
        headers: list[str] = []
        for row_idx, row in enumerate(table.rows):
            cells = [cell.text.strip().replace("\n", " ") for cell in row.cells]
            if not any(cells):
                continue
            if row_idx == 0:
                headers = cells
            elif headers and len(headers) == len(cells):
                paired = [f"{h}: {v}" for h, v in zip(headers, cells) if v]
                if paired:
                    blocks.append(" | ".join(paired))
            else:
                blocks.append(" | ".join(c for c in cells if c))

    combined = "\n\n".join(blocks).strip()
    if not combined:
        raise ValidationFailedError("DOCX document contains no readable text.")
    return [ExtractedPage(page_number=1, text=combined)]


def _extract_txt(content: bytes) -> list[ExtractedPage]:
    try:
        decoded = content.decode("utf-8-sig").strip()
    except UnicodeDecodeError as exc:
        raise ValidationFailedError("TXT file must be valid UTF-8 encoded text.") from exc
    if not decoded:
        raise ValidationFailedError("TXT file contains no readable text.")
    return [ExtractedPage(page_number=1, text=decoded)]


def _extract_csv(content: bytes, rows_per_section: int = 25) -> list[ExtractedPage]:
    """Extract CSV preserving column headers on every row so chunks stay factually self-contained."""
    try:
        decoded = content.decode("utf-8-sig")
        rows = [row for row in csv.reader(io.StringIO(decoded)) if any(cell.strip() for cell in row)]
    except Exception as exc:
        raise ValidationFailedError(f"Failed to parse CSV document: {exc}") from exc

    if not rows:
        raise ValidationFailedError("CSV file contains no non-empty rows.")

    headers = [h.strip() or f"column_{i + 1}" for i, h in enumerate(rows[0])]
    data_rows = rows[1:] if len(rows) > 1 else []
    if not data_rows:
        return [ExtractedPage(page_number=1, text=", ".join(headers), section_title="CSV Header")]

    formatted_records: list[str] = []
    for row_num, row in enumerate(data_rows, start=1):
        pairs = [
            f"{headers[idx] if idx < len(headers) else f'column_{idx + 1}'}: {val.strip()}"
            for idx, val in enumerate(row)
            if val.strip()
        ]
        if pairs:
            formatted_records.append(f"Row {row_num}: " + " | ".join(pairs))

    pages: list[ExtractedPage] = []
    for batch_idx in range(0, len(formatted_records), rows_per_section):
        batch = formatted_records[batch_idx : batch_idx + rows_per_section]
        section_num = (batch_idx // rows_per_section) + 1
        pages.append(
            ExtractedPage(
                page_number=section_num,
                section_title=f"CSV Rows {batch_idx + 1}-{batch_idx + len(batch)}",
                text="\n".join(batch),
            )
        )
    return pages


def extract_document_text(filename_or_ext: str, content: bytes) -> ExtractionResult:
    """Dispatch extraction by validated extension and return structured page text."""
    ext = (
        filename_or_ext.lower()
        if filename_or_ext.startswith(".")
        else Path(filename_or_ext).suffix.lower()
    )

    if ext == ".pdf":
        pages = _extract_pdf(content)
    elif ext == ".docx":
        pages = _extract_docx(content)
    elif ext == ".txt":
        pages = _extract_txt(content)
    elif ext == ".csv":
        pages = _extract_csv(content)
    else:
        raise ValidationFailedError(f"Unsupported document extension for extraction: '{ext}'.")

    total_chars = sum(len(p.text) for p in pages)
    return ExtractionResult(extension=ext, pages=tuple(pages), total_characters=total_chars)
