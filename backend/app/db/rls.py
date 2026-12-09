"""Trusted PostgreSQL Row-Level Security (RLS) transaction context binding.

CRITICAL SECURITY RULE:
Tenant and role identifiers MUST be constructed solely from cryptographically
verified JWT claims and server-side DB lookups—never from client request bodies
or query parameters. Using PostgreSQL `set_config(name, value, true)` guarantees:
  1. Values are bound strictly as parameterized arguments (SQL-injection-proof).
  2. `is_local = true` scopes settings to the current transaction only, so pooled
     connections can never leak tenant context between requests.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from typing import Any

RLS_SET_CONFIG_SQL = (
    "SELECT "
    "set_config('app.current_org_id', :org_id, true), "
    "set_config('app.current_user_id', :user_id, true), "
    "set_config('app.current_role_ids', :role_ids, true), "
    "set_config('app.is_org_admin', :is_org_admin, true)"
)


@dataclass(frozen=True)
class TenantRLSContext:
    """Verified identity context bound into PostgreSQL transaction-local RLS settings."""

    org_id: uuid.UUID
    user_id: uuid.UUID
    role_ids: tuple[uuid.UUID, ...]
    is_org_admin: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.org_id, uuid.UUID):
            raise TypeError("org_id must be a valid UUID instance.")
        if not isinstance(self.user_id, uuid.UUID):
            raise TypeError("user_id must be a valid UUID instance.")
        if not self.role_ids:
            raise ValueError("role_ids must contain at least one valid UUID.")
        for rid in self.role_ids:
            if not isinstance(rid, uuid.UUID):
                raise TypeError("Every entry in role_ids must be a valid UUID instance.")

    def to_sql_params(self) -> dict[str, str]:
        """Serialize verified UUIDs into bind parameters for PostgreSQL set_config()."""
        return {
            "org_id": str(self.org_id),
            "user_id": str(self.user_id),
            "role_ids": ",".join(str(rid) for rid in self.role_ids),
            "is_org_admin": "true" if self.is_org_admin else "false",
        }


async def apply_rls_context(session: Any, ctx: TenantRLSContext) -> None:
    """Apply transaction-local RLS session settings on an active AsyncSession."""
    params = ctx.to_sql_params()
    try:
        from sqlalchemy import text

        stmt: Any = text(RLS_SET_CONFIG_SQL)
    except ImportError:
        stmt = RLS_SET_CONFIG_SQL

    await session.execute(stmt, params)
