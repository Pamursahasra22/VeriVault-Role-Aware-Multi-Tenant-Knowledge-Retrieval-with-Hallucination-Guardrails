"""Organization settings endpoints (/api/v1/organizations/*)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Request
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.dependencies import (
    AuthenticatedUser,
    get_current_user,
    get_tenant_db_session,
    require_permissions,
)
from app.schemas.rbac import OrganizationResponse, UpdateOrganizationRequest
from app.services.rbac_service import RBACService

router = APIRouter(prefix="/organizations", tags=["Organizations"])
_service = RBACService()


@router.get("/current", response_model=OrganizationResponse)
async def get_current_organization(
    current_user: AuthenticatedUser = Depends(get_current_user),
    session: AsyncSession = Depends(get_tenant_db_session),
) -> OrganizationResponse:
    """Fetch the authenticated user's organization profile and guardrail thresholds."""
    return await _service.get_current_organization(session, current_user)


@router.patch("/current", response_model=OrganizationResponse)
async def update_current_organization(
    payload: UpdateOrganizationRequest,
    request: Request,
    current_user: AuthenticatedUser = Depends(require_permissions("org:manage")),
    session: AsyncSession = Depends(get_tenant_db_session),
) -> OrganizationResponse:
    """Update organization name or hallucination verification thresholds (requires org:manage)."""
    return await _service.update_current_organization(
        session,
        current_user,
        payload,
        ip_address=request.client.host if request.client else "unknown",
    )
