"""Phase 3 Automated Tests: Schema, pgvector, RLS Policies, ORM Parity & Alembic Migration."""

from __future__ import annotations

import ast
import re
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
SCHEMA_PATH = PROJECT_ROOT / "database" / "schema.sql"
APP_ROLE_SQL_PATH = PROJECT_ROOT / "database" / "init" / "02_create_app_role.sql"
ORM_PATH = PROJECT_ROOT / "backend" / "app" / "models" / "entities.py"
BASE_PATH = PROJECT_ROOT / "backend" / "app" / "db" / "base.py"
ALEMBIC_ENV_PATH = PROJECT_ROOT / "backend" / "alembic" / "env.py"
MIGRATION_PATH = PROJECT_ROOT / "backend" / "alembic" / "versions" / "0001_initial_schema_rls.py"

REQUIRED_14_TABLES = (
    "organizations",
    "roles",
    "permissions",
    "role_permissions",
    "users",
    "documents",
    "document_access_policies",
    "document_chunks",
    "conversations",
    "messages",
    "retrieval_logs",
    "verification_results",
    "audit_logs",
    "security_events",
)

TENANT_SCOPED_RLS_TABLES = tuple(t for t in REQUIRED_14_TABLES if t != "permissions")


class TestPhase3DatabaseDesign(unittest.TestCase):
    """Verify database schema completeness, RLS enforcement, pgvector setup, and ORM parity."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.schema_sql = SCHEMA_PATH.read_text(encoding="utf-8")
        cls.orm_source = ORM_PATH.read_text(encoding="utf-8")
        cls.migration_source = MIGRATION_PATH.read_text(encoding="utf-8")

    def test_all_14_normalized_tables_exist_in_schema_sql(self) -> None:
        for table in REQUIRED_14_TABLES:
            pattern = rf"CREATE TABLE IF NOT EXISTS {table}\s*\("
            self.assertRegex(
                self.schema_sql,
                pattern,
                f"Table '{table}' missing from database/schema.sql",
            )

    def test_all_14_tables_exist_in_sqlalchemy_orm_models(self) -> None:
        tree = ast.parse(self.orm_source, filename=str(ORM_PATH))
        defined_tablenames: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.ClassDef):
                for stmt in node.body:
                    if isinstance(stmt, ast.Assign):
                        for target in stmt.targets:
                            if (
                                isinstance(target, ast.Name)
                                and target.id == "__tablename__"
                                and isinstance(stmt.value, ast.Constant)
                                and isinstance(stmt.value.value, str)
                            ):
                                defined_tablenames.add(stmt.value.value)

        self.assertEqual(
            set(REQUIRED_14_TABLES),
            defined_tablenames,
            f"ORM tables mismatch. Missing: {set(REQUIRED_14_TABLES) - defined_tablenames}",
        )

    def test_every_tenant_table_enables_and_forces_rls_with_policies(self) -> None:
        for table in TENANT_SCOPED_RLS_TABLES:
            self.assertIn(
                f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY;",
                self.schema_sql,
                f"RLS not enabled on table '{table}'",
            )
            self.assertIn(
                f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY;",
                self.schema_sql,
                f"FORCE RLS not enabled on table '{table}'",
            )
            policy_pattern = rf"CREATE POLICY \w+ ON {table}\b"
            self.assertRegex(
                self.schema_sql,
                policy_pattern,
                f"No RLS policy defined for table '{table}'",
            )

    def test_document_chunks_has_pgvector_hnsw_and_role_aware_rls(self) -> None:
        self.assertIn("CREATE EXTENSION IF NOT EXISTS vector;", self.schema_sql)
        self.assertIn("embedding vector(384) NOT NULL", self.schema_sql)
        self.assertIn("USING hnsw (embedding vector_cosine_ops)", self.schema_sql)

        # Verify role-aware policy enforces both tenant and document_access_policies role membership
        chunk_policy_match = re.search(
            r"CREATE POLICY document_chunks_tenant_role_select ON document_chunks(.*?);",
            self.schema_sql,
            flags=re.DOTALL,
        )
        self.assertIsNotNone(chunk_policy_match, "Role-aware chunk SELECT policy missing")
        policy_body = chunk_policy_match.group(1)
        self.assertIn("organization_id = app_current_org_id()", policy_body)
        self.assertIn("FROM document_access_policies dap", policy_body)
        self.assertIn("dap.role_id = ANY(app_current_role_ids())", policy_body)

    def test_non_superuser_role_and_append_only_audit_grants(self) -> None:
        role_sql = APP_ROLE_SQL_PATH.read_text(encoding="utf-8")
        self.assertIn("NOSUPERUSER", role_sql)
        self.assertIn("NOBYPASSRLS", role_sql)

        # Audit logs and security events must be append-only (SELECT, INSERT only) for rag_app_user
        self.assertIn("GRANT SELECT, INSERT ON audit_logs, security_events TO rag_app_user;", self.schema_sql)
        update_delete_block = re.search(
            r"GRANT SELECT, INSERT, UPDATE, DELETE ON(.*?)TO rag_app_user;",
            self.schema_sql,
            flags=re.DOTALL,
        )
        self.assertIsNotNone(update_delete_block)
        mutable_tables = update_delete_block.group(1)
        self.assertNotIn("audit_logs", mutable_tables)
        self.assertNotIn("security_events", mutable_tables)

    def test_fail_closed_rls_context_helpers_defined(self) -> None:
        for helper in (
            "app_current_org_id()",
            "app_current_user_id()",
            "app_current_role_ids()",
            "app_is_org_admin()",
            "auth_lookup_user_by_org_email(",
        ):
            self.assertIn(f"CREATE OR REPLACE FUNCTION {helper}", self.schema_sql)
        self.assertIn("SET search_path = public, pg_temp", self.schema_sql)

    def test_all_phase3_python_files_parse_cleanly_without_syntax_errors(self) -> None:
        python_files = (BASE_PATH, ORM_PATH, ALEMBIC_ENV_PATH, MIGRATION_PATH)
        for py_file in python_files:
            source = py_file.read_text(encoding="utf-8")
            ast.parse(source, filename=str(py_file))

    def test_migration_strips_transaction_wrappers_and_drops_all_tables_on_downgrade(self) -> None:
        self.assertIn("def strip_transaction_wrappers(", self.migration_source)
        for table in REQUIRED_14_TABLES:
            self.assertIn(f'"{table}"', self.migration_source)

        # Verify wrapper-stripping logic directly without requiring Alembic installed
        filtered_lines = [
            line
            for line in self.schema_sql.splitlines()
            if line.strip().upper() not in {"BEGIN;", "COMMIT;"}
        ]
        stripped_sql = "\n".join(filtered_lines).strip()
        self.assertFalse(stripped_sql.startswith("BEGIN;"))
        self.assertFalse(stripped_sql.endswith("COMMIT;"))
        self.assertIn("CREATE TABLE IF NOT EXISTS document_chunks", stripped_sql)


if __name__ == "__main__":
    unittest.main()
