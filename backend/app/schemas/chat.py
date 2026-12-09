"""Pydantic v2 schemas for the verified 5-agent AI Knowledge Assistant & Conversation History APIs."""

from __future__ import annotations

import uuid
from datetime import datetime

from pydantic import BaseModel, Field

from app.schemas.generation import CitationResponse
from app.schemas.verification import ClaimVerificationResponse


class ChatQueryRequest(BaseModel):
    query: str = Field(min_length=1, max_length=2000)
    conversation_id: uuid.UUID | None = None
    top_k: int | None = Field(default=None, ge=1, le=12)


class VerificationSummaryResponse(BaseModel):
    verdict: str
    faithfulness_score: float
    total_claims: int
    supported_claims: int
    contradicted_claims: int
    neutral_claims: int
    regeneration_attempts: int
    verification_latency_ms: int
    claims: list[ClaimVerificationResponse]


class ChatQueryResponse(BaseModel):
    conversation_id: uuid.UUID
    message_id: uuid.UUID
    query: str
    answer: str
    response_status: str
    detected_intent: str
    relevant_departments: list[str]
    permission_decision: str
    total_latency_ms: int
    retrieval_latency_ms: int
    generation_latency_ms: int
    execution_trace: list[str]
    citations: list[CitationResponse]
    verification: VerificationSummaryResponse | None = None


class ConversationSummaryResponse(BaseModel):
    id: uuid.UUID
    user_id: uuid.UUID
    user_full_name: str | None = None
    user_email: str | None = None
    user_department: str | None = None
    title: str
    created_at: datetime
    updated_at: datetime
    message_count: int = 0


class ConversationListResponse(BaseModel):
    conversations: list[ConversationSummaryResponse]
    total: int


class ConversationMessageResponse(BaseModel):
    id: uuid.UUID
    sender: str
    content: str
    response_status: str
    latency_ms: int
    citations: list[dict]
    created_at: datetime
    verification: VerificationSummaryResponse | None = None


class ConversationDetailResponse(BaseModel):
    id: uuid.UUID
    user_id: uuid.UUID
    user_full_name: str | None = None
    user_email: str | None = None
    user_department: str | None = None
    title: str
    created_at: datetime
    updated_at: datetime
    messages: list[ConversationMessageResponse]
