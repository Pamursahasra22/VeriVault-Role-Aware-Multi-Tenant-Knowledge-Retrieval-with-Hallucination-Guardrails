"""End-to-end Phase 8 document preparation pipeline: extract -> injection scan -> chunk."""

from __future__ import annotations

import uuid
from dataclasses import dataclass

from app.services.chunking_service import DocumentChunker, PreparedChunk
from app.services.injection_scanner import (
    InjectionMatch,
    InjectionScanResult,
    scan_text_for_prompt_injection,
)
from app.services.text_extractor import ExtractedPage, extract_document_text

_SEVERITY_RANK = {"none": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


@dataclass(frozen=True)
class ProcessedDocumentArtifacts:
    """Sanitized, scanned, and chunked document artifacts ready for Phase 9 embedding & indexing."""

    document_id: uuid.UUID
    organization_id: uuid.UUID
    page_count: int
    total_characters: int
    injection_scan: InjectionScanResult
    chunks: tuple[PreparedChunk, ...]


def prepare_document_for_indexing(
    *,
    organization_id: uuid.UUID,
    document_id: uuid.UUID,
    filename_or_ext: str,
    content: bytes,
    title: str,
    department: str,
    confidentiality_level: str,
    chunk_size_tokens: int = 450,
    chunk_overlap_tokens: int = 75,
) -> ProcessedDocumentArtifacts:
    """Extract text, scan & sanitize against prompt injection, and build metadata-rich chunks."""
    extracted = extract_document_text(filename_or_ext, content)

    sanitized_pages: list[ExtractedPage] = []
    all_matches: list[InjectionMatch] = []
    highest_severity = "none"
    total_stripped = 0

    for page in extracted.pages:
        cleaned_text, scan = scan_text_for_prompt_injection(page.text)
        total_stripped += scan.invisible_chars_stripped
        if scan.flagged:
            all_matches.extend(scan.matches)
            if _SEVERITY_RANK[scan.highest_severity] > _SEVERITY_RANK[highest_severity]:
                highest_severity = scan.highest_severity
        if cleaned_text:
            sanitized_pages.append(
                ExtractedPage(
                    page_number=page.page_number,
                    section_title=page.section_title,
                    text=cleaned_text,
                )
            )

    aggregated_scan = InjectionScanResult(
        flagged=len(all_matches) > 0,
        highest_severity=highest_severity,
        matches=tuple(all_matches),
        invisible_chars_stripped=total_stripped,
    )

    chunker = DocumentChunker(
        chunk_size_tokens=chunk_size_tokens,
        chunk_overlap_tokens=chunk_overlap_tokens,
    )
    chunks = chunker.chunk_pages(
        pages=sanitized_pages,
        organization_id=organization_id,
        document_id=document_id,
        department=department,
        confidentiality_level=confidentiality_level,
        document_title=title,
        injection_risk_flagged=aggregated_scan.flagged,
    )

    return ProcessedDocumentArtifacts(
        document_id=document_id,
        organization_id=organization_id,
        page_count=len(sanitized_pages),
        total_characters=sum(len(p.text) for p in sanitized_pages),
        injection_scan=aggregated_scan,
        chunks=tuple(chunks),
    )
