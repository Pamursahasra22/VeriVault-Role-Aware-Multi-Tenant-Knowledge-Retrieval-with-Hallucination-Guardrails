"""Pydantic v2 schemas for Agent 4 (DeBERTa-v3 Hallucination Verification) inspection endpoint."""

from __future__ import annotations

from pydantic import BaseModel, Field


class EvidencePassageInput(BaseModel):
    document_title: str = Field(min_length=1, max_length=255)
    content: str = Field(min_length=5, max_length=8000)
    page_number: int | None = Field(default=1, ge=1)
    department: str = Field(default="General", max_length=100)


class VerifyClaimsRequest(BaseModel):
    answer_text: str = Field(min_length=2, max_length=6000)
    passages: list[EvidencePassageInput] = Field(min_length=1, max_length=15)
    attempt_number: int = Field(default=1, ge=1, le=5)


class ClaimVerificationResponse(BaseModel):
    claim_text: str
    verdict: str
    entailment_score: float
    contradiction_score: float
    neutral_score: float
    best_source_tag: str | None = None
    best_document_title: str | None = None
    evidence_excerpt: str | None = None


class VerifyClaimsResponse(BaseModel):
    verdict: str
    faithfulness_score: float
    total_claims: int
    supported_claims: int
    contradicted_claims: int
    neutral_claims: int
    should_regenerate: bool
    final_answer_text: str
    regeneration_feedback: str | None = None
    verification_latency_ms: int
    nli_model_name: str
    claims: list[ClaimVerificationResponse]
