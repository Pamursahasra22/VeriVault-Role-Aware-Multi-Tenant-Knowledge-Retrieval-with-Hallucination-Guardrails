"""Pure-Python pgvector literal formatting, hybrid re-ranking, and retrieval evidence structures."""

from __future__ import annotations

import re
import uuid
from dataclasses import dataclass, field
from typing import Any, Sequence

from app.services.embedding_service import validate_embedding_vector

_TERM_RE = re.compile(r"[a-z0-9]{2,}")
_STOPWORDS: frozenset[str] = frozenset(
    {
        "am", "an", "as", "at", "be", "by", "do", "go", "he", "if", "in", "is",
        "it", "me", "my", "no", "of", "on", "or", "so", "to", "up", "us", "we",
        "the", "and", "for", "are", "with", "that", "this", "from", "have", "what",
        "when", "where", "which", "who", "how", "does", "can", "our", "your", "about",
        "into", "they", "their", "there", "been", "were", "will", "would", "should",
    }
)


@dataclass(frozen=True)
class RetrievedEvidenceChunk:
    """Authorized document chunk returned by PostgreSQL RLS + pgvector search."""

    chunk_id: uuid.UUID
    document_id: uuid.UUID
    document_title: str
    original_filename: str
    chunk_index: int
    page_number: int | None
    department: str
    confidentiality_level: str
    content: str
    vector_similarity: float
    hybrid_score: float
    injection_risk_flagged: bool = False
    metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def citation_label(self) -> str:
        page_part = f"p.{self.page_number}" if self.page_number is not None else f"chunk {self.chunk_index}"
        return f"[{self.document_title} ({page_part})]"


@dataclass(frozen=True)
class RetrievalResult:
    """Output of Agent 2 (Secure Retrieval Agent)."""

    query: str
    chunks: tuple[RetrievedEvidenceChunk, ...]
    permission_decision: str  # allowed | no_authorized_evidence | skipped
    top_similarity_score: float | None
    retrieval_latency_ms: int
    retrieved_document_ids: tuple[uuid.UUID, ...]
    retrieved_chunk_ids: tuple[uuid.UUID, ...]


def format_pgvector_literal(vector: Sequence[float], expected_dimension: int = 384) -> str:
    """Validate and serialize a float vector into PostgreSQL pgvector '[v1,v2,...]' bind text."""
    normalized = validate_embedding_vector(vector, expected_dimension)
    return "[" + ",".join(f"{v:.8f}" for v in normalized) + "]"


def extract_query_terms(text: str, extra_keywords: Sequence[str] = ()) -> set[str]:
    """Extract normalized lowercase lexical terms for hybrid re-ranking."""
    raw = f"{text} {' '.join(extra_keywords)}".lower()
    return {t for t in _TERM_RE.findall(raw) if t not in _STOPWORDS}


def compute_keyword_coverage(query_terms: set[str], passage: str) -> float:
    """Compute fraction of query terms present in the passage (0.0 to 1.0)."""
    if not query_terms:
        return 0.0
    passage_terms = set(_TERM_RE.findall(passage.lower()))
    if not passage_terms:
        return 0.0
    hits = len(query_terms.intersection(passage_terms))
    return hits / len(query_terms)


def rerank_authorized_candidates(
    candidates: Sequence[dict[str, Any]],
    *,
    query: str,
    keywords: Sequence[str] = (),
    preferred_departments: Sequence[str] = (),
    min_similarity: float = 0.35,
    top_k: int = 6,
) -> tuple[RetrievedEvidenceChunk, ...]:
    """Filter by similarity threshold and rank ALREADY-authorized chunks via hybrid scoring."""
    query_terms = extract_query_terms(query, keywords)
    preferred_depts = {d.strip().lower() for d in preferred_departments if d.strip()}

    scored: list[RetrievedEvidenceChunk] = []
    for row in candidates:
        vec_sim = max(0.0, min(1.0, float(row["similarity"])))
        if vec_sim < min_similarity:
            continue

        content = str(row["content"])
        lexical = compute_keyword_coverage(query_terms, content)
        dept = str(row["department"])
        dept_boost = 0.03 if (preferred_depts and dept.lower() in preferred_depts) else 0.0
        hybrid = min(1.0, round((0.82 * vec_sim) + (0.18 * lexical) + dept_boost, 6))

        raw_meta = dict(row.get("metadata") or {})
        scored.append(
            RetrievedEvidenceChunk(
                chunk_id=uuid.UUID(str(row["chunk_id"])),
                document_id=uuid.UUID(str(row["document_id"])),
                document_title=str(row["document_title"]),
                original_filename=str(row["original_filename"]),
                chunk_index=int(row["chunk_index"]),
                page_number=int(row["page_number"]) if row.get("page_number") is not None else None,
                department=dept,
                confidentiality_level=str(row["confidentiality_level"]),
                content=content,
                vector_similarity=round(vec_sim, 6),
                hybrid_score=hybrid,
                injection_risk_flagged=bool(raw_meta.get("injection_risk_flagged", False)),
                metadata=raw_meta,
            )
        )

    scored.sort(key=lambda c: (c.hybrid_score, c.vector_similarity), reverse=True)
    return tuple(scored[:top_k])
