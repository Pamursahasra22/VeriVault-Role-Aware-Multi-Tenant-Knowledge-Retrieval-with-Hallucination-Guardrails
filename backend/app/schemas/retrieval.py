"""Pydantic v2 schemas for direct Secure Retrieval inspection endpoint (/api/v1/retrieval/search)."""

from __future__ import annotations

import uuid

from pydantic import BaseModel, Field


class RetrievalSearchRequest(BaseModel):
    query: str = Field(min_length=2, max_length=2000)
    departments: list[str] | None = None
    top_k: int | None = Field(default=None, ge=1, le=20)


class RetrievedChunkResponse(BaseModel):
    chunk_id: uuid.UUID
    document_id: uuid.UUID
    document_title: str
    original_filename: str
    chunk_index: int
    page_number: int | None = None
    department: str
    confidentiality_level: str
    content: str
    citation_label: str
    vector_similarity: float
    hybrid_score: float
    injection_risk_flagged: bool


class RetrievalSearchResponse(BaseModel):
    query: str
    permission_decision: str
    top_similarity_score: float | None = None
    retrieval_latency_ms: int
    retrieved_count: int
    chunks: list[RetrievedChunkResponse]
