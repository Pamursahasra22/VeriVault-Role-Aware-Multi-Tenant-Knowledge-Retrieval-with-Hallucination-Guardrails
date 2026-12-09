"""Tenant-scoped user management endpoints (/api/v1/users/*)."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Request, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.dependencies import (
    AuthenticatedUser,
    get_tenant_db_session,
    require_permissions,
)
from app.schemas.rbac import CreateUserRequest, UpdateUserRequest, UserResponse
from app.services.rbac_service import RBACService

router = APIRouter(prefix="/users", tags=["Users"])
_service = RBACService()


@router.get("", response_model=list[UserResponse])
async def list_users(
    _current_user: AuthenticatedUser = Depends(require_permissions("user:read")),
    session: AsyncSession = Depends(get_tenant_db_session),
) -> list[UserResponse]:
    """List users belonging strictly to the authenticated organization."""
    return await _service.list_users(session)


@router.post("", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
async def create_user(
    payload: CreateUserRequest,
    request: Request,
    current_user: AuthenticatedUser = Depends(require_permissions("user:manage")),
    session: AsyncSession = Depends(get_tenant_db_session),
) -> UserResponse:
    """Provision a new user inside the authenticated organization with an assigned role."""
    return await _service.create_user(
        session,
        current_user,
        payload,
        ip_address=request.client.host if request.client else "unknown",
    )


@router.get("/{user_id}", response_model=UserResponse)
async def get_user(
    user_id: uuid.UUID,
    _current_user: AuthenticatedUser = Depends(require_permissions("user:read")),
    session: AsyncSession = Depends(get_tenant_db_session),
) -> UserResponse:
    """Fetch a single user within the current organization (RLS blocks cross-tenant IDs)."""
    return await _service.get_user(session, user_id)


@router.patch("/{user_id}", response_model=UserResponse)
async def update_user(
    user_id: uuid.UUID,
    payload: UpdateUserRequest,
    request: Request,
    current_user: AuthenticatedUser = Depends(require_permissions("user:manage")),
    session: AsyncSession = Depends(get_tenant_db_session),
) -> UserResponse:
    """Update user department, role, or active status (auto-revokes tokens on role/active changes)."""
    return await _service.update_user(
        session,
        current_user,
        user_id,
        payload,
        ip_address=request.client.host if request.client else "unknown",
    )


@router.delete("/{user_id}", response_model=UserResponse)
async def deactivate_user(
    user_id: uuid.UUID,
    request: Request,
    current_user: AuthenticatedUser = Depends(require_permissions("user:manage")),
    session: AsyncSession = Depends(get_tenant_db_session),
) -> UserResponse:
    """Deactivate a user account and immediately revoke all active tokens."""
    return await _service.deactivate_user(
        session,
        current_user,
        user_id,
        ip_address=request.client.host if request.client else "unknown",
    )
