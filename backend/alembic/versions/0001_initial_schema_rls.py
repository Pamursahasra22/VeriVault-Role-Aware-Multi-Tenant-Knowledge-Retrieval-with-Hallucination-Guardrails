"""Initial multi-tenant PostgreSQL + pgvector + RLS schema.

Revision ID: 0001_initial_schema_rls
Revises:
Create Date: 2026-12-06 00:00:00.000000
"""

from __future__ import annotations

from pathlib import Path
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "0001_initial_schema_rls"
down_revision: Union[str, None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

SCHEMA_SQL_PATH = Path(__file__).resolve().parents[3] / "database" / "schema.sql"


def strip_transaction_wrappers(sql: str) -> str:
    """Remove top-level BEGIN;/COMMIT; lines so Alembic manages the transaction boundary."""
    filtered_lines: list[str] = []
    for line in sql.splitlines():
        stripped = line.strip().upper()
        if stripped in {"BEGIN;", "COMMIT;"}:
            continue
        filtered_lines.append(line)
    return "\n".join(filtered_lines).strip()


def upgrade() -> None:
    if not SCHEMA_SQL_PATH.is_file():
        raise FileNotFoundError(f"Canonical schema file not found: {SCHEMA_SQL_PATH}")

    raw_sql = SCHEMA_SQL_PATH.read_text(encoding="utf-8")
    migration_sql = strip_transaction_wrappers(raw_sql)
    op.execute(sa.text(migration_sql))


def downgrade() -> None:
    # Drop tables in reverse foreign-key dependency order
    tables_in_drop_order = (
        "security_events",
        "audit_logs",
        "verification_results",
        "retrieval_logs",
        "messages",
        "conversations",
        "document_chunks",
        "document_access_policies",
        "documents",
        "users",
        "role_permissions",
        "permissions",
        "roles",
        "organizations",
    )
    for table in tables_in_drop_order:
        op.execute(sa.text(f"DROP TABLE IF EXISTS {table} CASCADE;"))

    # Drop custom security and helper functions
    functions_to_drop = (
        "auth_lookup_user_by_org_email(VARCHAR, VARCHAR)",
        "app_is_org_admin()",
        "app_current_role_ids()",
        "app_current_user_id()",
        "app_current_org_id()",
        "set_updated_at()",
    )
    for fn in functions_to_drop:
        op.execute(sa.text(f"DROP FUNCTION IF EXISTS {fn} CASCADE;"))
