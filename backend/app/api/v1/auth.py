"""Authentication & organization onboarding HTTP endpoints (/api/v1/auth/*)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Request, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.dependencies import AuthenticatedUser, get_current_user
from app.core.config import Settings, get_settings
from app.core.exceptions import RateLimitError
from app.core.rate_limit import RedisSlidingWindowLimiter
from app.core.redis_client import get_redis
from app.db.session import get_admin_session_factory, get_db_session
from app.schemas.auth import (
    AuthenticatedUserResponse,
    LoginRequest,
    LogoutRequest,
    MessageResponse,
    RefreshTokenRequest,
    RegisterOrganizationRequest,
    RegisterOrganizationResponse,
    TokenPairResponse,
)
from app.services.auth_service import AuthService
from app.services.token_store import RedisRefreshTokenStore

router = APIRouter(prefix="/auth", tags=["Authentication"])


def _client_ip(request: Request) -> str:
    """Use the direct socket peer address so clients cannot spoof rate-limit keys."""
    return request.client.host if request.client else "unknown"


async def _enforce_auth_rate_limit(request: Request, scope: str, settings: Settings) -> None:
    limiter = RedisSlidingWindowLimiter(get_redis())
    key = f"auth:{scope}:{_client_ip(request)}"
    decision = await limiter.check(
        key,
        limit=settings.rate_limit_auth_per_minute,
        window_seconds=60,
        request_id=getattr(request.state, "request_id", ""),
    )
    if not decision.allowed:
        raise RateLimitError(
            "Too many authentication attempts. Please try again later.",
            retry_after=decision.retry_after_seconds,
        )


def _build_auth_service(settings: Settings) -> AuthService:
    return AuthService(settings=settings, token_store=RedisRefreshTokenStore(get_redis()))


@router.post(
    "/register-organization",
    response_model=RegisterOrganizationResponse,
    status_code=status.HTTP_201_CREATED,
)
async def register_organization(
    payload: RegisterOrganizationRequest,
    request: Request,
    settings: Settings = Depends(get_settings),
) -> RegisterOrganizationResponse:
    """Register a new tenant organization with 6 default RBAC roles and an initial Org Admin."""
    await _enforce_auth_rate_limit(request, "register", settings)
    service = _build_auth_service(settings)
    admin_factory = get_admin_session_factory()
    async with admin_factory() as admin_session:
        return await service.register_organization(
            admin_session,
            payload,
            ip_address=_client_ip(request),
            user_agent=request.headers.get("User-Agent"),
        )


@router.post("/login", response_model=TokenPairResponse)
async def login(
    payload: LoginRequest,
    request: Request,
    session: AsyncSession = Depends(get_db_session),
    settings: Settings = Depends(get_settings),
) -> TokenPairResponse:
    """Authenticate an organizational user and issue JWT access + rotating refresh tokens."""
    await _enforce_auth_rate_limit(request, "login", settings)
    service = _build_auth_service(settings)
    return await service.login(
        session,
        payload,
        ip_address=_client_ip(request),
        user_agent=request.headers.get("User-Agent"),
    )


@router.post("/refresh", response_model=TokenPairResponse)
async def refresh_token(
    payload: RefreshTokenRequest,
    request: Request,
    session: AsyncSession = Depends(get_db_session),
    settings: Settings = Depends(get_settings),
) -> TokenPairResponse:
    """Rotate a refresh token; replay of a rotated token revokes the entire session family."""
    await _enforce_auth_rate_limit(request, "refresh", settings)
    service = _build_auth_service(settings)
    return await service.refresh_tokens(
        session,
        payload.refresh_token,
        ip_address=_client_ip(request),
    )


@router.post("/logout", response_model=MessageResponse)
async def logout(
    payload: LogoutRequest,
    settings: Settings = Depends(get_settings),
) -> MessageResponse:
    """Revoke the current refresh token family."""
    service = _build_auth_service(settings)
    await service.logout(payload.refresh_token)
    return MessageResponse(message="Logged out successfully.")


@router.post("/logout-all", response_model=MessageResponse)
async def logout_all(
    request: Request,
    current_user: AuthenticatedUser = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
    settings: Settings = Depends(get_settings),
) -> MessageResponse:
    """Revoke all active sessions for the current user by incrementing token_version."""
    service = _build_auth_service(settings)
    await service.logout_all_sessions(
        session,
        current_user.to_rls_context(),
        ip_address=_client_ip(request),
    )
    return MessageResponse(message="All active sessions have been revoked.")


@router.get("/me", response_model=AuthenticatedUserResponse)
async def get_me(
    current_user: AuthenticatedUser = Depends(get_current_user),
) -> AuthenticatedUserResponse:
    """Return the authenticated user's verified profile, organization, role, and permissions."""
    return AuthenticatedUserResponse(
        user_id=current_user.user_id,
        organization_id=current_user.org_id,
        organization_slug=current_user.org_slug,
        email=current_user.email,
        full_name=current_user.full_name,
        department=current_user.department,
        role_id=current_user.role_id,
        role_name=current_user.role_name,
        is_org_admin=current_user.is_org_admin,
        permissions=sorted(current_user.permissions),
        last_login_at=current_user.last_login_at,
    )
