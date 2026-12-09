"""Alembic migration environment configured for PostgreSQL admin URL via environment."""

from __future__ import annotations

import os
from logging.config import fileConfig
from pathlib import Path

from alembic import context
from sqlalchemy import engine_from_config, pool

from app.core.env_validator import parse_env_file
from app.db.base import Base
import app.models  # noqa: F401  # Registers all 14 ORM tables on Base.metadata

config = context.config
if config.config_file_name is not None:
    fileConfig(config.config_file_name)

target_metadata = Base.metadata


def _resolve_sync_admin_url() -> str:
    """Resolve DATABASE_ADMIN_URL from OS env or project .env and normalize to psycopg sync driver."""
    url = os.environ.get("DATABASE_ADMIN_URL")
    if not url:
        root_env = Path(__file__).resolve().parents[2] / ".env"
        if root_env.is_file():
            url = parse_env_file(root_env).get("DATABASE_ADMIN_URL")
    if not url:
        raise RuntimeError(
            "DATABASE_ADMIN_URL must be set in environment or project .env before running Alembic."
        )
    # Alembic uses a synchronous engine; switch asyncpg scheme to psycopg v3
    return url.replace("postgresql+asyncpg://", "postgresql+psycopg://", 1)


def run_migrations_offline() -> None:
    """Generate SQL migration scripts without a live DB connection."""
    url = _resolve_sync_admin_url()
    context.configure(
        url=url,
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        compare_type=True,
    )
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    """Run migrations directly against PostgreSQL using the admin role."""
    cfg_section = config.get_section(config.config_ini_section, {})
    cfg_section["sqlalchemy.url"] = _resolve_sync_admin_url()
    connectable = engine_from_config(
        cfg_section,
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,
    )
    with connectable.connect() as connection:
        context.configure(
            connection=connection,
            target_metadata=target_metadata,
            compare_type=True,
        )
        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
