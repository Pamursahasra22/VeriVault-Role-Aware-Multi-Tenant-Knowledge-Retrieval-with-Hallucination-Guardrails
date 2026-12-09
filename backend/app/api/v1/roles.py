"""Role and permission management endpoints (/api/v1/roles/*)."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Request, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.dependencies import (
    AuthenticatedUser,
    get_tenant_db_session,
    require_permissions,
)
from app.schemas.auth import MessageResponse
from app.schemas.rbac import (
    CreateRoleRequest,
    PermissionResponse,
    RoleResponse,
    UpdateRoleRequest,
)
from app.services.rbac_service import RBACService

router = APIRouter(prefix="/roles", tags=["Roles & Permissions"])
_service = RBACService()


@router.get("/permissions/catalog", response_model=list[PermissionResponse])
async def list_permissions_catalog(
    _current_user: AuthenticatedUser = Depends(require_permissions("role:read")),
    session: AsyncSession = Depends(get_tenant_db_session),
) -> list[PermissionResponse]:
    """List all assignable RBAC permission codes."""
    return await _service.list_permissions_catalog(session)


@router.get("", response_model=list[RoleResponse])
async def list_roles(
    _current_user: AuthenticatedUser = Depends(require_permissions("role:read")),
    session: AsyncSession = Depends(get_tenant_db_session),
) -> list[RoleResponse]:
    """List built-in and custom roles within the authenticated user's organization."""
    return await _service.list_roles(session)


@router.post("", response_model=RoleResponse, status_code=status.HTTP_201_CREATED)
async def create_role(
    payload: CreateRoleRequest,
    request: Request,
    current_user: AuthenticatedUser = Depends(require_permissions("role:manage")),
    session: AsyncSession = Depends(get_tenant_db_session),
) -> RoleResponse:
    """Create a new custom role scoped strictly to the authenticated organization."""
    return await _service.create_role(
        session,
        current_user,
        payload,
        ip_address=request.client.host if request.client else "unknown",
    )


@router.patch("/{role_id}", response_model=RoleResponse)
async def update_role(
    role_id: uuid.UUID,
    payload: UpdateRoleRequest,
    request: Request,
    current_user: AuthenticatedUser = Depends(require_permissions("role:manage")),
    session: AsyncSession = Depends(get_tenant_db_session),
) -> RoleResponse:
    """Update a role's description or permission mapping inside the current organization."""
    return await _service.update_role(
        session,
        current_user,
        role_id,
        payload,
        ip_address=request.client.host if request.client else "unknown",
    )


@router.delete("/{role_id}", response_model=MessageResponse)
async def delete_role(
    role_id: uuid.UUID,
    request: Request,
    current_user: AuthenticatedUser = Depends(require_permissions("role:manage")),
    session: AsyncSession = Depends(get_tenant_db_session),
) -> MessageResponse:
    """Delete an unassigned custom role (built-in system roles cannot be deleted)."""
    await _service.delete_role(
        session,
        current_user,
        role_id,
        ip_address=request.client.host if request.client else "unknown",
    )
    return MessageResponse(message="Role deleted successfully.")
