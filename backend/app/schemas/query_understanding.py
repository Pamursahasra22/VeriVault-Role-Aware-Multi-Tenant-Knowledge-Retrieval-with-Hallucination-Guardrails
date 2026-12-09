"""Pydantic v2 schemas for Agent 1 (Query Understanding) inspection endpoint."""

from __future__ import annotations

from pydantic import BaseModel, Field


class QueryAnalyzeRequest(BaseModel):
    query: str = Field(min_length=1, max_length=2000)
    use_llm: bool = Field(default=True)


class QueryAnalyzeResponse(BaseModel):
    original_query: str
    normalized_query: str
    intent: str
    requires_retrieval: bool
    keywords: list[str]
    relevant_departments: list[str]
    confidence: float
    used_llm: bool
    security_flag: bool
    security_signals: list[str]
    reasoning: str
