"""Admin Analytics Dashboard, AI Performance, Audit Logs & Security Monitoring APIs (/api/v1/monitoring/*)."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Query
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.dependencies import (
    AuthenticatedUser,
    get_tenant_db_session,
    require_permissions,
)
from app.schemas.monitoring import (
    AIPerformanceResponse,
    AnalyticsOverviewResponse,
    AuditLogItemResponse,
    AuditLogListResponse,
    SecurityEventItemResponse,
    SecurityEventListResponse,
)
from app.services.monitoring_service import MonitoringService

router = APIRouter(prefix="/monitoring", tags=["Audit, Security & Analytics"])


@router.get("/analytics/overview", response_model=AnalyticsOverviewResponse)
async def get_analytics_overview(
    window_days: int = Query(default=14, ge=1, le=90),
    current_user: AuthenticatedUser = Depends(require_permissions("analytics:read")),
    session: AsyncSession = Depends(get_tenant_db_session),
) -> AnalyticsOverviewResponse:
    """Return all 10 Dashboard KPIs and 6 real backend analytics charts for the organization."""
    service = MonitoringService()
    data = await service.get_analytics_overview(
        session=session,
        org_id=current_user.org_id,
        window_days=window_days,
    )
    return AnalyticsOverviewResponse(**data)


@router.get("/ai-performance", response_model=AIPerformanceResponse)
async def get_ai_performance_analytics(
    window_days: int = Query(default=14, ge=1, le=90),
    current_user: AuthenticatedUser = Depends(require_permissions("analytics:read")),
    session: AsyncSession = Depends(get_tenant_db_session),
) -> AIPerformanceResponse:
    """Return claim-level DeBERTa-v3 faithfulness stats, regeneration recovery rates, and P50/P95 latencies."""
    service = MonitoringService()
    data = await service.get_ai_performance(
        session=session,
        org_id=current_user.org_id,
        window_days=window_days,
    )
    return AIPerformanceResponse(**data)


@router.get("/audit-logs", response_model=AuditLogListResponse)
async def list_audit_logs(
    action: str | None = Query(default=None, max_length=100),
    status: str | None = Query(default=None, pattern="^(success|denied|failure)$"),
    user_id: uuid.UUID | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    current_user: AuthenticatedUser = Depends(require_permissions("audit:read")),
    session: AsyncSession = Depends(get_tenant_db_session),
) -> AuditLogListResponse:
    """Return paginated immutable audit logs strictly within the authenticated organization."""
    service = MonitoringService()
    items, total = await service.list_audit_logs(
        session=session,
        org_id=current_user.org_id,
        action=action,
        status=status,
        user_id=user_id,
        limit=limit,
        offset=offset,
    )
    return AuditLogListResponse(
        items=[AuditLogItemResponse(**i) for i in items],
        total=total,
        limit=limit,
        offset=offset,
    )


@router.get("/security-events", response_model=SecurityEventListResponse)
async def list_security_events(
    event_type: str | None = Query(default=None, max_length=80),
    severity: str | None = Query(default=None, pattern="^(low|medium|high|critical)$"),
    user_id: uuid.UUID | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    current_user: AuthenticatedUser = Depends(require_permissions("security:read")),
    session: AsyncSession = Depends(get_tenant_db_session),
) -> SecurityEventListResponse:
    """Return paginated security events and severity counts strictly within the authenticated organization."""
    service = MonitoringService()
    items, total, severity_counts = await service.list_security_events(
        session=session,
        org_id=current_user.org_id,
        event_type=event_type,
        severity=severity,
        user_id=user_id,
        limit=limit,
        offset=offset,
    )
    return SecurityEventListResponse(
        items=[SecurityEventItemResponse(**i) for i in items],
        total=total,
        limit=limit,
        offset=offset,
        severity_counts=severity_counts,
    )
