"""Async SQLAlchemy 2.0 engine, connection pools, and RLS-bound session helpers."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from sqlalchemy import text
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from app.core.config import Settings
from app.db.rls import TenantRLSContext, apply_rls_context

_app_engine: AsyncEngine | None = None
_app_session_factory: async_sessionmaker[AsyncSession] | None = None
_admin_engine: AsyncEngine | None = None
_admin_session_factory: async_sessionmaker[AsyncSession] | None = None


def init_db_engines(settings: Settings) -> None:
    """Initialize runtime (NOBYPASSRLS) and restricted admin async SQLAlchemy engines."""
    global _app_engine, _app_session_factory, _admin_engine, _admin_session_factory

    _app_engine = create_async_engine(
        settings.database_app_url,
        pool_pre_ping=True,
        pool_size=settings.db_pool_size,
        max_overflow=settings.db_max_overflow,
        echo=settings.app_debug,
    )
    _app_session_factory = async_sessionmaker(
        bind=_app_engine,
        class_=AsyncSession,
        expire_on_commit=False,
        autoflush=False,
    )

    # Admin engine is reserved strictly for new-organization provisioning (Phase 5)
    # and never injected into tenant-scoped query routes.
    _admin_engine = create_async_engine(
        settings.database_admin_url,
        pool_pre_ping=True,
        pool_size=2,
        max_overflow=2,
        echo=False,
    )
    _admin_session_factory = async_sessionmaker(
        bind=_admin_engine,
        class_=AsyncSession,
        expire_on_commit=False,
        autoflush=False,
    )


async def dispose_db_engines() -> None:
    """Dispose all database connection pools gracefully on shutdown."""
    global _app_engine, _app_session_factory, _admin_engine, _admin_session_factory
    if _app_engine is not None:
        await _app_engine.dispose()
        _app_engine = None
        _app_session_factory = None
    if _admin_engine is not None:
        await _admin_engine.dispose()
        _admin_engine = None
        _admin_session_factory = None


def get_app_session_factory() -> async_sessionmaker[AsyncSession]:
    if _app_session_factory is None:
        raise RuntimeError("Application database engine is not initialized.")
    return _app_session_factory


def get_admin_session_factory() -> async_sessionmaker[AsyncSession]:
    if _admin_session_factory is None:
        raise RuntimeError("Admin database engine is not initialized.")
    return _admin_session_factory


async def get_db_session() -> AsyncIterator[AsyncSession]:
    """Yield an unauthenticated runtime session (fail-closed under RLS; for health/login RPC)."""
    factory = get_app_session_factory()
    async with factory() as session:
        yield session


@asynccontextmanager
async def tenant_rls_session(ctx: TenantRLSContext) -> AsyncIterator[AsyncSession]:
    """Open a transaction on rag_app_user and bind verified tenant/role RLS settings."""
    factory = get_app_session_factory()
    async with factory() as session:
        async with session.begin():
            await apply_rls_context(session, ctx)
            yield session


async def check_database_and_rls_status(session: AsyncSession) -> dict[str, object]:
    """Verify DB connectivity and prove the active connection role cannot bypass RLS."""
    row = (
        await session.execute(
            text(
                "SELECT current_user AS db_user, rolsuper, rolbypassrls "
                "FROM pg_roles WHERE rolname = current_user"
            )
        )
    ).mappings().one()
    rls_enforced = (not bool(row["rolsuper"])) and (not bool(row["rolbypassrls"]))
    return {
        "connected": True,
        "db_user": str(row["db_user"]),
        "rls_enforced": rls_enforced,
    }
