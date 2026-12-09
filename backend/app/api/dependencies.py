"""Trusted FastAPI authentication dependency resolving verified user, role, permissions, and RLS context."""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator, Callable
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from fastapi import Depends, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings, get_settings
from app.core.exceptions import AuthenticationError, AuthorizationError
from app.core.jwt_tokens import decode_access_token
from app.core.rbac import evaluate_permissions
from app.db.rls import TenantRLSContext, apply_rls_context
from app.db.session import get_app_session_factory, get_db_session
from app.models.entities import (
    Organization,
    Permission,
    Role,
    RolePermission,
    SecurityEvent,
    User,
)

bearer_scheme = HTTPBearer(auto_error=False)


@dataclass(frozen=True)
class AuthenticatedUser:
    """Server-verified identity attached to every protected route."""

    user_id: uuid.UUID
    org_id: uuid.UUID
    org_slug: str
    email: str
    full_name: str
    department: str
    role_id: uuid.UUID
    role_name: str
    is_org_admin: bool
    permissions: frozenset[str]
    token_version: int
    last_login_at: datetime | None = None

    def to_rls_context(self) -> TenantRLSContext:
        """Convert trusted identity into PostgreSQL transaction-local RLS context."""
        return TenantRLSContext(
            org_id=self.org_id,
            user_id=self.user_id,
            role_ids=(self.role_id,),
            is_org_admin=self.is_org_admin,
        )


async def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    session: AsyncSession = Depends(get_db_session),
    settings: Settings = Depends(get_settings),
) -> AuthenticatedUser:
    """Verify JWT access token, validate live token_version under RLS, and load user permissions."""
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise AuthenticationError("Missing or invalid Authorization Bearer token.")

    claims = decode_access_token(
        credentials.credentials,
        secret=settings.jwt_secret_key,
        algorithm=settings.jwt_algorithm,
    )

    async with session.begin():
        await apply_rls_context(
            session,
            TenantRLSContext(
                org_id=claims.org_id,
                user_id=claims.user_id,
                role_ids=(claims.role_id,),
                is_org_admin=claims.is_org_admin,
            ),
        )
        row = (
            await session.execute(
                select(
                    User.id,
                    User.organization_id,
                    User.email,
                    User.full_name,
                    User.department,
                    User.role_id,
                    User.is_active,
                    User.token_version,
                    User.last_login_at,
                    Organization.slug.label("org_slug"),
                    Organization.is_active.label("org_active"),
                    Role.name.label("role_name"),
                    Role.is_admin_role,
                )
                .join(Organization, Organization.id == User.organization_id)
                .join(Role, Role.id == User.role_id)
                .where(User.id == claims.user_id)
            )
        ).mappings().first()

        if (
            row is None
            or not bool(row["is_active"])
            or not bool(row["org_active"])
            or int(row["token_version"]) != claims.token_version
        ):
            raise AuthenticationError("Authentication session is no longer valid.")

        perm_codes = (
            await session.execute(
                select(Permission.code)
                .join(RolePermission, RolePermission.permission_id == Permission.id)
                .where(RolePermission.role_id == row["role_id"])
            )
        ).scalars().all()

    return AuthenticatedUser(
        user_id=uuid.UUID(str(row["id"])),
        org_id=uuid.UUID(str(row["organization_id"])),
        org_slug=str(row["org_slug"]),
        email=str(row["email"]),
        full_name=str(row["full_name"]),
        department=str(row["department"]),
        role_id=uuid.UUID(str(row["role_id"])),
        role_name=str(row["role_name"]),
        is_org_admin=bool(row["is_admin_role"]),
        permissions=frozenset(perm_codes),
        token_version=int(row["token_version"]),
        last_login_at=row["last_login_at"],
    )


async def get_tenant_db_session(
    current_user: AuthenticatedUser = Depends(get_current_user),
) -> AsyncIterator[AsyncSession]:
    """Yield an AsyncSession bound to the authenticated user's transaction-local PostgreSQL RLS context."""
    factory = get_app_session_factory()
    async with factory() as session:
        async with session.begin():
            await apply_rls_context(session, current_user.to_rls_context())
            yield session


def require_permissions(
    *required_codes: str, require_all: bool = True
) -> Callable[..., Any]:
    """FastAPI dependency enforcing granular RBAC permissions and logging unauthorized attempts."""

    async def _guard(
        request: Request,
        current_user: AuthenticatedUser = Depends(get_current_user),
    ) -> AuthenticatedUser:
        decision = evaluate_permissions(
            current_user.permissions,
            required_codes,
            is_org_admin=current_user.is_org_admin,
            require_all=require_all,
        )
        if not decision.allowed:
            # Persist unauthorized_role_access event in its own committed transaction
            factory = get_app_session_factory()
            async with factory() as sec_session:
                async with sec_session.begin():
                    await apply_rls_context(sec_session, current_user.to_rls_context())
                    sec_session.add(
                        SecurityEvent(
                            organization_id=current_user.org_id,
                            user_id=current_user.user_id,
                            event_type="unauthorized_role_access",
                            severity="high",
                            description=decision.reason,
                            ip_address=request.client.host if request.client else "unknown",
                            event_metadata={
                                "path": request.url.path,
                                "method": request.method,
                                "role_name": current_user.role_name,
                                "required_permissions": list(required_codes),
                                "missing_permissions": list(decision.missing_permissions),
                            },
                        )
                    )
            raise AuthorizationError(decision.reason)
        return current_user

    return _guard
