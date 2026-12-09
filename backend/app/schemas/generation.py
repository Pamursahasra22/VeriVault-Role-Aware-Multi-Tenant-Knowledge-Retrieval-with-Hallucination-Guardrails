"""Pydantic v2 schemas for Agent 3 grounded answer preview endpoint."""

from __future__ import annotations

import uuid

from pydantic import BaseModel, Field


class GeneratePreviewRequest(BaseModel):
    query: str = Field(min_length=2, max_length=2000)
    top_k: int | None = Field(default=None, ge=1, le=12)


class CitationResponse(BaseModel):
    source_tag: str
    chunk_id: uuid.UUID
    document_id: uuid.UUID
    document_title: str
    original_filename: str
    page_number: int | None = None
    chunk_index: int
    department: str
    confidentiality_level: str
    excerpt: str
    vector_similarity: float
    hybrid_score: float
    injection_risk_flagged: bool


class GeneratePreviewResponse(BaseModel):
    query: str
    detected_intent: str
    requires_retrieval: bool
    permission_decision: str
    answer: str
    insufficient_evidence: bool
    used_llm: bool
    model_name: str
    generation_latency_ms: int
    cited_source_tags: list[str]
    citations: list[CitationResponse]
