"""Pydantic v2 schemas for Admin Analytics Dashboard, AI Performance Telemetry, Audit Logs & Security Monitoring."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel


class DashboardKPIs(BaseModel):
    total_organizations: int
    total_registered_users: int
    total_uploaded_documents: int
    total_questions_asked: int
    successful_retrieval_requests: int
    unauthorized_access_attempts: int
    unsupported_answer_detection_count: int
    average_faithfulness_score: float
    average_response_time_ms: float
    p95_response_latency_ms: float


class DailyQueryPoint(BaseModel):
    date: str
    total_queries: int
    verified_queries: int
    fallback_queries: int


class DepartmentUsagePoint(BaseModel):
    department: str
    documents_count: int
    queries_count: int


class VerificationOutcomePoint(BaseModel):
    verdict: str
    count: int


class SecurityEventSummaryPoint(BaseModel):
    event_type: str
    severity: str
    count: int


class RetrievalActivityPoint(BaseModel):
    permission_decision: str
    count: int
    avg_latency_ms: float
    avg_similarity: float


class SystemPerformancePoint(BaseModel):
    date: str
    avg_response_ms: float
    p95_response_ms: float
    avg_retrieval_ms: float
    avg_verification_ms: float
    avg_faithfulness_score: float


class AnalyticsOverviewResponse(BaseModel):
    window_days: int
    kpis: DashboardKPIs
    daily_ai_queries: list[DailyQueryPoint]
    department_wise_usage: list[DepartmentUsagePoint]
    verification_outcomes: list[VerificationOutcomePoint]
    security_events: list[SecurityEventSummaryPoint]
    retrieval_activity: list[RetrievalActivityPoint]
    system_performance: list[SystemPerformancePoint]


class AIPerformanceResponse(BaseModel):
    window_days: int
    total_verified_responses: int
    total_claims_evaluated: int
    supported_claims_total: int
    contradicted_claims_total: int
    neutral_claims_total: int
    average_faithfulness_score: float
    regeneration_triggered_count: int
    regeneration_recovered_count: int
    rejection_count: int
    p50_response_latency_ms: float
    p95_response_latency_ms: float
    avg_retrieval_latency_ms: float
    avg_verification_latency_ms: float
    daily_trend: list[SystemPerformancePoint]


class AuditLogItemResponse(BaseModel):
    id: uuid.UUID
    organization_id: uuid.UUID
    user_id: uuid.UUID | None = None
    user_email: str | None = None
    action: str
    resource_type: str
    resource_id: uuid.UUID | None = None
    status: str
    ip_address: str | None = None
    user_agent: str | None = None
    details: dict[str, Any]
    created_at: datetime


class AuditLogListResponse(BaseModel):
    items: list[AuditLogItemResponse]
    total: int
    limit: int
    offset: int


class SecurityEventItemResponse(BaseModel):
    id: uuid.UUID
    organization_id: uuid.UUID | None = None
    user_id: uuid.UUID | None = None
    user_email: str | None = None
    event_type: str
    severity: str
    description: str
    ip_address: str | None = None
    metadata: dict[str, Any]
    created_at: datetime


class SecurityEventListResponse(BaseModel):
    items: list[SecurityEventItemResponse]
    total: int
    limit: int
    offset: int
    severity_counts: dict[str, int]
