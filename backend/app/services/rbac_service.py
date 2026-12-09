"""Tenant-isolated RBAC service managing organization settings, custom roles, and users."""

from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy import delete, func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.dependencies import AuthenticatedUser
from app.core.exceptions import ConflictError, NotFoundError
from app.core.rbac import (
    validate_org_guardrail_settings,
    validate_role_deletion,
    validate_role_mutation,
    validate_user_mutation,
)
from app.core.security import hash_password
from app.models.entities import (
    AuditLog,
    Organization,
    Permission,
    Role,
    RolePermission,
    User,
)
from app.schemas.rbac import (
    CreateRoleRequest,
    CreateUserRequest,
    OrganizationResponse,
    PermissionResponse,
    RoleResponse,
    UpdateOrganizationRequest,
    UpdateRoleRequest,
    UpdateUserRequest,
    UserResponse,
)


class RBACService:
    """All queries execute inside an RLS-bound tenant transaction on rag_app_user."""

    # ------------------------------------------------------------------
    # Organization Settings
    # ------------------------------------------------------------------
    async def get_current_organization(
        self, session: AsyncSession, actor: AuthenticatedUser
    ) -> OrganizationResponse:
        org = await session.scalar(select(Organization).where(Organization.id == actor.org_id))
        if org is None:
            raise NotFoundError("Organization not found.")
        return OrganizationResponse(
            id=org.id,
            name=org.name,
            slug=org.slug,
            is_active=org.is_active,
            settings=dict(org.settings or {}),
            created_at=org.created_at,
            updated_at=org.updated_at,
        )

    async def update_current_organization(
        self,
        session: AsyncSession,
        actor: AuthenticatedUser,
        payload: UpdateOrganizationRequest,
        *,
        ip_address: str | None = None,
    ) -> OrganizationResponse:
        org = await session.scalar(select(Organization).where(Organization.id == actor.org_id))
        if org is None:
            raise NotFoundError("Organization not found.")

        changed: dict[str, Any] = {}
        if payload.name is not None:
            org.name = payload.name.strip()
            changed["name"] = org.name
        if payload.settings is not None:
            validated = validate_org_guardrail_settings(payload.settings.model_dump())
            org.settings = validated
            changed["settings"] = validated

        await session.flush()
        session.add(
            AuditLog(
                organization_id=actor.org_id,
                user_id=actor.user_id,
                action="organization.updated",
                resource_type="organization",
                resource_id=org.id,
                status="success",
                ip_address=ip_address,
                details=changed,
            )
        )
        return OrganizationResponse(
            id=org.id,
            name=org.name,
            slug=org.slug,
            is_active=org.is_active,
            settings=dict(org.settings or {}),
            created_at=org.created_at,
            updated_at=org.updated_at,
        )

    # ------------------------------------------------------------------
    # Permissions & Roles
    # ------------------------------------------------------------------
    async def list_permissions_catalog(self, session: AsyncSession) -> list[PermissionResponse]:
        rows = (await session.execute(select(Permission).order_by(Permission.code))).scalars().all()
        return [
            PermissionResponse(
                id=p.id, code=p.code, category=p.category, description=p.description
            )
            for p in rows
        ]

    async def list_roles(self, session: AsyncSession) -> list[RoleResponse]:
        roles = (
            await session.execute(select(Role).order_by(Role.is_system_role.desc(), Role.name))
        ).scalars().all()
        if not roles:
            return []

        role_ids = [r.id for r in roles]
        perm_rows = (
            await session.execute(
                select(RolePermission.role_id, Permission.code)
                .join(Permission, Permission.id == RolePermission.permission_id)
                .where(RolePermission.role_id.in_(role_ids))
            )
        ).all()
        perms_by_role: dict[uuid.UUID, list[str]] = {rid: [] for rid in role_ids}
        for rid, code in perm_rows:
            perms_by_role.setdefault(rid, []).append(code)

        count_rows = (
            await session.execute(
                select(User.role_id, func.count(User.id))
                .where(User.role_id.in_(role_ids))
                .group_by(User.role_id)
            )
        ).all()
        counts_by_role = {rid: int(cnt) for rid, cnt in count_rows}

        return [
            RoleResponse(
                id=r.id,
                organization_id=r.organization_id,
                name=r.name,
                description=r.description,
                is_system_role=r.is_system_role,
                is_admin_role=r.is_admin_role,
                permissions=sorted(perms_by_role.get(r.id, [])),
                user_count=counts_by_role.get(r.id, 0),
                created_at=r.created_at,
            )
            for r in roles
        ]

    async def create_role(
        self,
        session: AsyncSession,
        actor: AuthenticatedUser,
        payload: CreateRoleRequest,
        *,
        ip_address: str | None = None,
    ) -> RoleResponse:
        validated_codes = validate_role_mutation(
            actor_is_admin=actor.is_org_admin,
            target_is_system_role=False,
            target_is_admin_role=False,
            requested_is_admin_role=payload.is_admin_role,
            requested_permissions=payload.permission_codes,
        )

        role = Role(
            organization_id=actor.org_id,
            name=payload.name.strip(),
            description=payload.description.strip(),
            is_system_role=False,
            is_admin_role=payload.is_admin_role,
        )
        session.add(role)
        try:
            await session.flush()
        except IntegrityError as exc:
            raise ConflictError("A role with this name already exists in your organization.") from exc

        perm_rows = (
            await session.execute(select(Permission).where(Permission.code.in_(validated_codes)))
        ).scalars().all()
        for perm in perm_rows:
            session.add(
                RolePermission(
                    organization_id=actor.org_id,
                    role_id=role.id,
                    permission_id=perm.id,
                )
            )

        session.add(
            AuditLog(
                organization_id=actor.org_id,
                user_id=actor.user_id,
                action="role.created",
                resource_type="role",
                resource_id=role.id,
                status="success",
                ip_address=ip_address,
                details={"name": role.name, "permissions": list(validated_codes)},
            )
        )
        return RoleResponse(
            id=role.id,
            organization_id=role.organization_id,
            name=role.name,
            description=role.description,
            is_system_role=role.is_system_role,
            is_admin_role=role.is_admin_role,
            permissions=list(validated_codes),
            user_count=0,
            created_at=role.created_at,
        )

    async def update_role(
        self,
        session: AsyncSession,
        actor: AuthenticatedUser,
        role_id: uuid.UUID,
        payload: UpdateRoleRequest,
        *,
        ip_address: str | None = None,
    ) -> RoleResponse:
        role = await session.scalar(select(Role).where(Role.id == role_id))
        if role is None:
            raise NotFoundError("Role not found.")

        existing_codes = (
            await session.execute(
                select(Permission.code)
                .join(RolePermission, RolePermission.permission_id == Permission.id)
                .where(RolePermission.role_id == role.id)
            )
        ).scalars().all()

        requested_perms = (
            payload.permission_codes if payload.permission_codes is not None else list(existing_codes)
        )
        requested_is_admin = (
            payload.is_admin_role if payload.is_admin_role is not None else role.is_admin_role
        )
        rename_requested = payload.name is not None and payload.name.strip() != role.name

        validated_codes = validate_role_mutation(
            actor_is_admin=actor.is_org_admin,
            target_is_system_role=role.is_system_role,
            target_is_admin_role=role.is_admin_role,
            requested_is_admin_role=requested_is_admin,
            requested_permissions=requested_perms,
            rename_requested=rename_requested,
        )

        if payload.name is not None:
            role.name = payload.name.strip()
        if payload.description is not None:
            role.description = payload.description.strip()
        role.is_admin_role = requested_is_admin

        if payload.permission_codes is not None:
            await session.execute(
                delete(RolePermission).where(RolePermission.role_id == role.id)
            )
            perm_rows = (
                await session.execute(select(Permission).where(Permission.code.in_(validated_codes)))
            ).scalars().all()
            for perm in perm_rows:
                session.add(
                    RolePermission(
                        organization_id=actor.org_id,
                        role_id=role.id,
                        permission_id=perm.id,
                    )
                )

        try:
            await session.flush()
        except IntegrityError as exc:
            raise ConflictError("A role with this name already exists in your organization.") from exc

        user_count = int(
            await session.scalar(select(func.count(User.id)).where(User.role_id == role.id)) or 0
        )
        session.add(
            AuditLog(
                organization_id=actor.org_id,
                user_id=actor.user_id,
                action="role.updated",
                resource_type="role",
                resource_id=role.id,
                status="success",
                ip_address=ip_address,
                details={"name": role.name, "permissions": list(validated_codes)},
            )
        )
        return RoleResponse(
            id=role.id,
            organization_id=role.organization_id,
            name=role.name,
            description=role.description,
            is_system_role=role.is_system_role,
            is_admin_role=role.is_admin_role,
            permissions=list(validated_codes),
            user_count=user_count,
            created_at=role.created_at,
        )

    async def delete_role(
        self,
        session: AsyncSession,
        actor: AuthenticatedUser,
        role_id: uuid.UUID,
        *,
        ip_address: str | None = None,
    ) -> None:
        role = await session.scalar(select(Role).where(Role.id == role_id))
        if role is None:
            raise NotFoundError("Role not found.")

        assigned_count = int(
            await session.scalar(select(func.count(User.id)).where(User.role_id == role.id)) or 0
        )
        validate_role_deletion(
            is_system_role=role.is_system_role,
            assigned_user_count=assigned_count,
        )

        role_name = role.name
        await session.delete(role)
        session.add(
            AuditLog(
                organization_id=actor.org_id,
                user_id=actor.user_id,
                action="role.deleted",
                resource_type="role",
                resource_id=role_id,
                status="success",
                ip_address=ip_address,
                details={"name": role_name},
            )
        )

    # ------------------------------------------------------------------
    # Users (Strictly Tenant-Scoped via RLS)
    # ------------------------------------------------------------------
    async def list_users(self, session: AsyncSession) -> list[UserResponse]:
        rows = (
            await session.execute(
                select(User, Role.name.label("role_name"))
                .join(Role, Role.id == User.role_id)
                .order_by(User.created_at.desc())
            )
        ).all()
        return [
            UserResponse(
                id=u.id,
                organization_id=u.organization_id,
                email=u.email,
                full_name=u.full_name,
                department=u.department,
                role_id=u.role_id,
                role_name=role_name,
                is_active=u.is_active,
                last_login_at=u.last_login_at,
                created_at=u.created_at,
            )
            for u, role_name in rows
        ]

    async def get_user(self, session: AsyncSession, user_id: uuid.UUID) -> UserResponse:
        row = (
            await session.execute(
                select(User, Role.name.label("role_name"))
                .join(Role, Role.id == User.role_id)
                .where(User.id == user_id)
            )
        ).first()
        if row is None:
            raise NotFoundError("User not found.")
        u, role_name = row
        return UserResponse(
            id=u.id,
            organization_id=u.organization_id,
            email=u.email,
            full_name=u.full_name,
            department=u.department,
            role_id=u.role_id,
            role_name=role_name,
            is_active=u.is_active,
            last_login_at=u.last_login_at,
            created_at=u.created_at,
        )

    async def create_user(
        self,
        session: AsyncSession,
        actor: AuthenticatedUser,
        payload: CreateUserRequest,
        *,
        ip_address: str | None = None,
    ) -> UserResponse:
        # RLS guarantees this role query only resolves roles inside actor.org_id
        role = await session.scalar(select(Role).where(Role.id == payload.role_id))
        if role is None:
            raise NotFoundError("Selected role does not exist in your organization.")

        if role.is_admin_role and not actor.is_org_admin:
            from app.core.exceptions import AuthorizationError

            raise AuthorizationError("Only Organization Admins may provision administrative accounts.")

        user = User(
            organization_id=actor.org_id,
            role_id=role.id,
            email=payload.email.lower().strip(),
            password_hash=hash_password(payload.password),
            full_name=payload.full_name.strip(),
            department=payload.department.strip(),
            is_active=True,
            token_version=1,
        )
        session.add(user)
        try:
            await session.flush()
        except IntegrityError as exc:
            raise ConflictError("A user with this email already exists in your organization.") from exc

        session.add(
            AuditLog(
                organization_id=actor.org_id,
                user_id=actor.user_id,
                action="user.created",
                resource_type="user",
                resource_id=user.id,
                status="success",
                ip_address=ip_address,
                details={"email": user.email, "role_name": role.name, "department": user.department},
            )
        )
        return UserResponse(
            id=user.id,
            organization_id=user.organization_id,
            email=user.email,
            full_name=user.full_name,
            department=user.department,
            role_id=user.role_id,
            role_name=role.name,
            is_active=user.is_active,
            last_login_at=user.last_login_at,
            created_at=user.created_at,
        )

    async def update_user(
        self,
        session: AsyncSession,
        actor: AuthenticatedUser,
        user_id: uuid.UUID,
        payload: UpdateUserRequest,
        *,
        ip_address: str | None = None,
    ) -> UserResponse:
        row = (
            await session.execute(
                select(User, Role)
                .join(Role, Role.id == User.role_id)
                .where(User.id == user_id)
            )
        ).first()
        if row is None:
            raise NotFoundError("User not found.")

        user, current_role = row
        target_role = current_role
        new_role_is_admin: bool | None = None

        if payload.role_id is not None and payload.role_id != user.role_id:
            target_role = await session.scalar(select(Role).where(Role.id == payload.role_id))
            if target_role is None:
                raise NotFoundError("Target role does not exist in your organization.")
            if target_role.is_admin_role and not actor.is_org_admin:
                from app.core.exceptions import AuthorizationError

                raise AuthorizationError(
                    "Only Organization Admins may assign administrative roles."
                )
            new_role_is_admin = target_role.is_admin_role

        active_admin_count = int(
            await session.scalar(
                select(func.count(User.id))
                .join(Role, Role.id == User.role_id)
                .where(User.is_active.is_(True), Role.is_admin_role.is_(True))
            )
            or 0
        )

        revoke_tokens = validate_user_mutation(
            actor_user_id=actor.user_id,
            target_user_id=user.id,
            target_currently_admin=current_role.is_admin_role,
            active_admin_count=active_admin_count,
            new_is_active=payload.is_active,
            new_role_is_admin=new_role_is_admin,
        )

        if payload.full_name is not None:
            user.full_name = payload.full_name.strip()
        if payload.department is not None:
            user.department = payload.department.strip()
        if payload.role_id is not None:
            user.role_id = target_role.id
        if payload.is_active is not None:
            user.is_active = payload.is_active

        if revoke_tokens:
            user.token_version += 1

        await session.flush()
        session.add(
            AuditLog(
                organization_id=actor.org_id,
                user_id=actor.user_id,
                action="user.updated",
                resource_type="user",
                resource_id=user.id,
                status="success",
                ip_address=ip_address,
                details={
                    "role_name": target_role.name,
                    "is_active": user.is_active,
                    "tokens_revoked": revoke_tokens,
                },
            )
        )
        return UserResponse(
            id=user.id,
            organization_id=user.organization_id,
            email=user.email,
            full_name=user.full_name,
            department=user.department,
            role_id=user.role_id,
            role_name=target_role.name,
            is_active=user.is_active,
            last_login_at=user.last_login_at,
            created_at=user.created_at,
        )

    async def deactivate_user(
        self,
        session: AsyncSession,
        actor: AuthenticatedUser,
        user_id: uuid.UUID,
        *,
        ip_address: str | None = None,
    ) -> UserResponse:
        return await self.update_user(
            session,
            actor,
            user_id,
            UpdateUserRequest(is_active=False),
            ip_address=ip_address,
        )
