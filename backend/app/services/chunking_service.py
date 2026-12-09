"""Token-aware, sentence-preserving recursive document chunker with security metadata propagation."""

from __future__ import annotations

import re
import uuid
from dataclasses import dataclass, field
from typing import Any

from app.services.text_extractor import ExtractedPage

# Match word/punctuation tokens closely approximating subword token counts without heavy runtime deps
_TOKEN_RE = re.compile(r"\w+|[^\w\s]", re.UNICODE)
_SENTENCE_SPLIT_RE = re.compile(
    r"(?<!\bMr\.)(?<!\bMrs\.)(?<!\bMs\.)(?<!\bDr\.)(?<!\bInc\.)(?<!\bLtd\.)(?<!\be\.g\.)(?<!\bi\.e\.)(?<=[.!?])\s+"
)


@dataclass(frozen=True)
class PreparedChunk:
    """Metadata-rich chunk ready for Sentence Transformer embedding and pgvector persistence."""

    organization_id: uuid.UUID
    document_id: uuid.UUID
    chunk_index: int
    content: str
    token_count: int
    page_number: int | None
    department: str
    confidentiality_level: str
    metadata: dict[str, Any] = field(default_factory=dict)


def estimate_token_count(text: str) -> int:
    """Estimate token count deterministically (~1.1x regex word/symbol units)."""
    if not text.strip():
        return 0
    return len(_TOKEN_RE.findall(text))


def split_into_sentences(paragraph: str) -> list[str]:
    """Split a paragraph into complete sentences without breaking decimal numbers or common abbreviations."""
    cleaned = paragraph.strip()
    if not cleaned:
        return []
    raw_sentences = _SENTENCE_SPLIT_RE.split(cleaned)
    return [s.strip() for s in raw_sentences if s.strip()]


def _split_oversized_sentence(sentence: str, max_tokens: int) -> list[str]:
    """Fallback word-level split only when a single sentence exceeds max_tokens."""
    words = sentence.split()
    segments: list[str] = []
    current: list[str] = []
    current_tokens = 0

    for word in words:
        w_tokens = max(1, estimate_token_count(word))
        if current and (current_tokens + w_tokens) > max_tokens:
            segments.append(" ".join(current))
            current = [word]
            current_tokens = w_tokens
        else:
            current.append(word)
            current_tokens += w_tokens

    if current:
        segments.append(" ".join(current))
    return segments


class DocumentChunker:
    """Recursive paragraph -> sentence -> token chunker with sentence-aligned overlap."""

    def __init__(self, *, chunk_size_tokens: int = 450, chunk_overlap_tokens: int = 75) -> None:
        if chunk_size_tokens < 20:
            raise ValueError("chunk_size_tokens must be at least 20.")
        if chunk_overlap_tokens < 0 or chunk_overlap_tokens >= chunk_size_tokens:
            raise ValueError("chunk_overlap_tokens must be >= 0 and < chunk_size_tokens.")
        self._chunk_size = chunk_size_tokens
        self._overlap = chunk_overlap_tokens

    def _page_to_atomic_units(self, page_text: str) -> list[str]:
        units: list[str] = []
        paragraphs = [p.strip() for p in page_text.split("\n\n") if p.strip()]
        for para in paragraphs:
            # Keep compact newline-delimited lists/CSV rows intact per line when appropriate
            if "\n" in para and para.startswith("Row "):
                lines = [ln.strip() for ln in para.splitlines() if ln.strip()]
                units.extend(lines)
                continue

            for sentence in split_into_sentences(para):
                if estimate_token_count(sentence) > self._chunk_size:
                    units.extend(_split_oversized_sentence(sentence, self._chunk_size))
                else:
                    units.append(sentence)
        return units

    def _select_overlap_tail(self, current_units: list[str]) -> list[str]:
        if self._overlap <= 0 or not current_units:
            return []
        overlap_units: list[str] = []
        running_tokens = 0
        for unit in reversed(current_units):
            u_tokens = estimate_token_count(unit)
            if overlap_units and (running_tokens + u_tokens) > self._overlap:
                break
            overlap_units.append(unit)
            running_tokens += u_tokens
            if running_tokens >= self._overlap:
                break
        overlap_units.reverse()
        return overlap_units

    def chunk_pages(
        self,
        *,
        pages: tuple[ExtractedPage, ...] | list[ExtractedPage],
        organization_id: uuid.UUID,
        document_id: uuid.UUID,
        department: str,
        confidentiality_level: str,
        document_title: str = "",
        injection_risk_flagged: bool = False,
    ) -> list[PreparedChunk]:
        """Convert extracted pages into ordered PreparedChunk objects preserving all security metadata."""
        prepared: list[PreparedChunk] = []
        chunk_index = 0

        for page in pages:
            units = self._page_to_atomic_units(page.text)
            if not units:
                continue

            current_units: list[str] = []
            current_tokens = 0

            for unit in units:
                u_tokens = max(1, estimate_token_count(unit))
                if current_units and (current_tokens + u_tokens) > self._chunk_size:
                    chunk_text = " ".join(current_units).strip()
                    prepared.append(
                        PreparedChunk(
                            organization_id=organization_id,
                            document_id=document_id,
                            chunk_index=chunk_index,
                            content=chunk_text,
                            token_count=estimate_token_count(chunk_text),
                            page_number=page.page_number,
                            department=department,
                            confidentiality_level=confidentiality_level,
                            metadata={
                                "document_title": document_title,
                                "section_title": page.section_title,
                                "untrusted_data": True,
                                "injection_risk_flagged": injection_risk_flagged,
                            },
                        )
                    )
                    chunk_index += 1

                    # Carry sentence-aligned overlap into next chunk
                    overlap_units = self._select_overlap_tail(current_units)
                    current_units = overlap_units + [unit]
                    current_tokens = sum(max(1, estimate_token_count(u)) for u in current_units)
                else:
                    current_units.append(unit)
                    current_tokens += u_tokens

            if current_units:
                chunk_text = " ".join(current_units).strip()
                prepared.append(
                    PreparedChunk(
                        organization_id=organization_id,
                        document_id=document_id,
                        chunk_index=chunk_index,
                        content=chunk_text,
                        token_count=estimate_token_count(chunk_text),
                        page_number=page.page_number,
                        department=department,
                        confidentiality_level=confidentiality_level,
                        metadata={
                            "document_title": document_title,
                            "section_title": page.section_title,
                            "untrusted_data": True,
                            "injection_risk_flagged": injection_risk_flagged,
                        },
                    )
                )
                chunk_index += 1

        return prepared
