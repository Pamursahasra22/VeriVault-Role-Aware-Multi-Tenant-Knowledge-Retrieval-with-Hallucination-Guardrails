"""Authentication, organization onboarding, and refresh token rotation service."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select, text, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.core.exceptions import AuthenticationError, ConflictError
from app.core.jwt_tokens import (
    create_access_token,
    create_refresh_token,
    decode_refresh_token,
)
from app.core.security import (
    DUMMY_PASSWORD_HASH,
    hash_password,
    verify_password,
)
from app.db.rls import TenantRLSContext, apply_rls_context
from app.models.entities import (
    AuditLog,
    Organization,
    Permission,
    Role,
    RolePermission,
    SecurityEvent,
    User,
)
from app.schemas.auth import (
    AuthenticatedUserResponse,
    LoginRequest,
    RegisterOrganizationRequest,
    RegisterOrganizationResponse,
    TokenPairResponse,
)
from app.services.role_templates import DEFAULT_ORGANIZATION_ROLES
from app.services.token_store import RefreshTokenStoreProtocol


class AuthService:
    """Trusted server-side authentication, tenant provisioning, and session lifecycle manager."""

    def __init__(self, settings: Settings, token_store: RefreshTokenStoreProtocol) -> None:
        self._settings = settings
        self._token_store = token_store

    async def register_organization(
        self,
        admin_session: AsyncSession,
        payload: RegisterOrganizationRequest,
        *,
        ip_address: str | None = None,
        user_agent: str | None = None,
    ) -> RegisterOrganizationResponse:
        """Atomically create a new tenant, seed its 6 default RBAC roles, and create its Org Admin."""
        async with admin_session.begin():
            existing_org = await admin_session.scalar(
                select(Organization.id).where(Organization.slug == payload.organization_slug)
            )
            if existing_org is not None:
                raise ConflictError("An organization with this slug already exists.")

            org = Organization(
                name=payload.organization_name.strip(),
                slug=payload.organization_slug,
            )
            admin_session.add(org)
            await admin_session.flush()

            # Load global permissions catalog seeded in Phase 3
            perm_rows = (await admin_session.execute(select(Permission))).scalars().all()
            perm_by_code = {perm.code: perm.id for perm in perm_rows}

            org_admin_role: Role | None = None
            org_admin_perms: list[str] = []
            seeded_role_names: list[str] = []

            for template in DEFAULT_ORGANIZATION_ROLES:
                role = Role(
                    organization_id=org.id,
                    name=template.name,
                    description=template.description,
                    is_system_role=True,
                    is_admin_role=template.is_admin_role,
                )
                admin_session.add(role)
                await admin_session.flush()
                seeded_role_names.append(role.name)

                for code in template.permission_codes:
                    perm_id = perm_by_code.get(code)
                    if perm_id is not None:
                        admin_session.add(
                            RolePermission(
                                organization_id=org.id,
                                role_id=role.id,
                                permission_id=perm_id,
                            )
                        )

                if template.name == "Organization Admin":
                    org_admin_role = role
                    org_admin_perms = list(template.permission_codes)

            if org_admin_role is None:  # pragma: no cover - defensive invariant
                raise RuntimeError("Organization Admin default role template missing.")

            now_utc = datetime.now(timezone.utc)
            admin_user = User(
                organization_id=org.id,
                role_id=org_admin_role.id,
                email=payload.admin_email.lower().strip(),
                password_hash=hash_password(payload.admin_password),
                full_name=payload.admin_full_name.strip(),
                department=payload.department.strip(),
                is_active=True,
                token_version=1,
                last_login_at=now_utc,
            )
            admin_session.add(admin_user)
            try:
                await admin_session.flush()
            except IntegrityError as exc:
                raise ConflictError("Organization or administrator email already exists.") from exc

            admin_session.add(
                AuditLog(
                    organization_id=org.id,
                    user_id=admin_user.id,
                    action="organization.registered",
                    resource_type="organization",
                    resource_id=org.id,
                    status="success",
                    ip_address=ip_address,
                    user_agent=user_agent,
                    details={"slug": org.slug, "seeded_roles": seeded_role_names},
                )
            )

        tokens = await self._issue_token_pair(
            user_id=admin_user.id,
            org_id=org.id,
            role_id=org_admin_role.id,
            role_name=org_admin_role.name,
            is_org_admin=True,
            token_version=admin_user.token_version,
        )

        return RegisterOrganizationResponse(
            organization_id=org.id,
            organization_name=org.name,
            organization_slug=org.slug,
            seeded_roles=seeded_role_names,
            admin_user=AuthenticatedUserResponse(
                user_id=admin_user.id,
                organization_id=org.id,
                organization_slug=org.slug,
                email=admin_user.email,
                full_name=admin_user.full_name,
                department=admin_user.department,
                role_id=org_admin_role.id,
                role_name=org_admin_role.name,
                is_org_admin=True,
                permissions=org_admin_perms,
                last_login_at=now_utc,
            ),
            tokens=tokens,
        )

    async def login(
        self,
        session: AsyncSession,
        payload: LoginRequest,
        *,
        ip_address: str | None = None,
        user_agent: str | None = None,
    ) -> TokenPairResponse:
        """Authenticate a user via scoped SECURITY DEFINER RPC without weakening RLS."""
        auth_failed = False
        user_id: uuid.UUID | None = None
        org_id: uuid.UUID | None = None
        role_id: uuid.UUID | None = None
        role_name = ""
        is_org_admin = False
        token_version = 1

        async with session.begin():
            row = (
                await session.execute(
                    text(
                        "SELECT * FROM auth_lookup_user_by_org_email(:org_slug, :email)"
                    ),
                    {
                        "org_slug": payload.organization_slug,
                        "email": payload.email.lower().strip(),
                    },
                )
            ).mappings().first()

            if row is None:
                # Constant-time dummy hash check prevents timing-based user enumeration
                verify_password(payload.password, DUMMY_PASSWORD_HASH)
                session.add(
                    SecurityEvent(
                        organization_id=None,
                        user_id=None,
                        event_type="auth_login_failed",
                        severity="low",
                        description="Failed login attempt for unrecognized organization or email.",
                        ip_address=ip_address,
                        event_metadata={"org_slug": payload.organization_slug},
                    )
                )
                auth_failed = True
            else:
                password_valid = verify_password(payload.password, str(row["password_hash"]))
                org_id = uuid.UUID(str(row["organization_id"]))
                user_id = uuid.UUID(str(row["user_id"]))
                role_id = uuid.UUID(str(row["role_id"]))
                role_name = str(row["role_name"])
                is_org_admin = bool(row["is_admin_role"])
                token_version = int(row["token_version"])

                # Bind RLS context for this user's tenant so audit/security writes succeed cleanly
                await apply_rls_context(
                    session,
                    TenantRLSContext(
                        org_id=org_id,
                        user_id=user_id,
                        role_ids=(role_id,),
                        is_org_admin=is_org_admin,
                    ),
                )

                if not password_valid or not bool(row["user_is_active"]) or not bool(row["org_is_active"]):
                    session.add(
                        SecurityEvent(
                            organization_id=org_id,
                            user_id=user_id,
                            event_type="auth_login_failed",
                            severity="medium",
                            description="Invalid credentials or inactive account/organization.",
                            ip_address=ip_address,
                            event_metadata={"org_slug": payload.organization_slug},
                        )
                    )
                    auth_failed = True
                else:
                    await session.execute(
                        update(User)
                        .where(User.id == user_id)
                        .values(last_login_at=datetime.now(timezone.utc))
                    )
                    session.add(
                        AuditLog(
                            organization_id=org_id,
                            user_id=user_id,
                            action="auth.login",
                            resource_type="user",
                            resource_id=user_id,
                            status="success",
                            ip_address=ip_address,
                            user_agent=user_agent,
                            details={"role_name": role_name},
                        )
                    )

        if auth_failed or user_id is None or org_id is None or role_id is None:
            raise AuthenticationError("Invalid organization, email, or password.")

        return await self._issue_token_pair(
            user_id=user_id,
            org_id=org_id,
            role_id=role_id,
            role_name=role_name,
            is_org_admin=is_org_admin,
            token_version=token_version,
        )

    async def refresh_tokens(
        self,
        session: AsyncSession,
        refresh_token: str,
        *,
        ip_address: str | None = None,
    ) -> TokenPairResponse:
        """Rotate a single-use refresh token and revoke the entire family on replay attack."""
        claims = decode_refresh_token(
            refresh_token,
            secret=self._settings.jwt_secret_key,
            algorithm=self._settings.jwt_algorithm,
        )

        # Mint next token JTI upfront so Redis rotation happens atomically
        next_refresh, next_jti, family_id, ttl_seconds = create_refresh_token(
            user_id=claims.user_id,
            org_id=claims.org_id,
            token_version=claims.token_version,
            secret=self._settings.jwt_secret_key,
            algorithm=self._settings.jwt_algorithm,
            expire_days=self._settings.refresh_token_expire_days,
            family_id=claims.family_id,
        )

        rotation = await self._token_store.rotate(
            family_id=claims.family_id,
            presented_jti=claims.jti,
            next_jti=next_jti,
            ttl_seconds=ttl_seconds,
        )

        if not rotation.valid:
            if rotation.reuse_detected:
                async with session.begin():
                    await apply_rls_context(
                        session,
                        TenantRLSContext(
                            org_id=claims.org_id,
                            user_id=claims.user_id,
                            role_ids=(uuid.UUID(int=0),),
                            is_org_admin=False,
                        ),
                    )
                    session.add(
                        SecurityEvent(
                            organization_id=claims.org_id,
                            user_id=claims.user_id,
                            event_type="token_reuse_detected",
                            severity="critical",
                            description=rotation.reason,
                            ip_address=ip_address,
                            event_metadata={"family_id": claims.family_id},
                        )
                    )
            raise AuthenticationError(rotation.reason or "Invalid or revoked refresh token.")

        # Verify user is still active and token_version matches DB under RLS
        async with session.begin():
            await apply_rls_context(
                session,
                TenantRLSContext(
                    org_id=claims.org_id,
                    user_id=claims.user_id,
                    role_ids=(uuid.UUID(int=0),),
                    is_org_admin=False,
                ),
            )
            row = (
                await session.execute(
                    select(
                        User.id,
                        User.organization_id,
                        User.role_id,
                        User.is_active,
                        User.token_version,
                        Role.name.label("role_name"),
                        Role.is_admin_role,
                    )
                    .join(Role, Role.id == User.role_id)
                    .where(User.id == claims.user_id)
                )
            ).mappings().first()

            if (
                row is None
                or not bool(row["is_active"])
                or int(row["token_version"]) != claims.token_version
            ):
                await self._token_store.revoke_family(family_id)
                raise AuthenticationError("Session has been revoked.")

        access_token, expires_in = create_access_token(
            user_id=claims.user_id,
            org_id=claims.org_id,
            role_id=uuid.UUID(str(row["role_id"])),
            role_name=str(row["role_name"]),
            is_org_admin=bool(row["is_admin_role"]),
            token_version=int(row["token_version"]),
            secret=self._settings.jwt_secret_key,
            algorithm=self._settings.jwt_algorithm,
            expire_minutes=self._settings.access_token_expire_minutes,
        )

        return TokenPairResponse(
            access_token=access_token,
            refresh_token=next_refresh,
            expires_in=expires_in,
        )

    async def logout(self, refresh_token: str | None) -> None:
        """Revoke the active refresh token family if provided."""
        if not refresh_token:
            return
        try:
            claims = decode_refresh_token(
                refresh_token,
                secret=self._settings.jwt_secret_key,
                algorithm=self._settings.jwt_algorithm,
            )
            await self._token_store.revoke_family(claims.family_id)
        except AuthenticationError:
            return

    async def logout_all_sessions(
        self,
        session: AsyncSession,
        ctx: TenantRLSContext,
        *,
        ip_address: str | None = None,
    ) -> None:
        """Invalidate every active access and refresh token for this user by incrementing token_version."""
        async with session.begin():
            await apply_rls_context(session, ctx)
            await session.execute(
                update(User)
                .where(User.id == ctx.user_id)
                .values(token_version=User.token_version + 1)
            )
            session.add(
                AuditLog(
                    organization_id=ctx.org_id,
                    user_id=ctx.user_id,
                    action="auth.logout_all",
                    resource_type="user",
                    resource_id=ctx.user_id,
                    status="success",
                    ip_address=ip_address,
                    details={"reason": "user_initiated_global_revocation"},
                )
            )

    async def _issue_token_pair(
        self,
        *,
        user_id: uuid.UUID,
        org_id: uuid.UUID,
        role_id: uuid.UUID,
        role_name: str,
        is_org_admin: bool,
        token_version: int,
    ) -> TokenPairResponse:
        access_token, expires_in = create_access_token(
            user_id=user_id,
            org_id=org_id,
            role_id=role_id,
            role_name=role_name,
            is_org_admin=is_org_admin,
            token_version=token_version,
            secret=self._settings.jwt_secret_key,
            algorithm=self._settings.jwt_algorithm,
            expire_minutes=self._settings.access_token_expire_minutes,
        )
        refresh_token, jti, family_id, ttl_seconds = create_refresh_token(
            user_id=user_id,
            org_id=org_id,
            token_version=token_version,
            secret=self._settings.jwt_secret_key,
            algorithm=self._settings.jwt_algorithm,
            expire_days=self._settings.refresh_token_expire_days,
        )
        await self._token_store.register_family(family_id, jti, ttl_seconds)
        return TokenPairResponse(
            access_token=access_token,
            refresh_token=refresh_token,
            expires_in=expires_in,
        )
