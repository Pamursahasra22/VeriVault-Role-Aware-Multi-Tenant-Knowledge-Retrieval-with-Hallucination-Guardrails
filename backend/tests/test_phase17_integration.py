"""Phase 17 automated Frontend-Backend Integration & API Contract-Parity verification suite."""

from __future__ import annotations

import ast
import re
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
BACKEND_DIR = PROJECT_ROOT / "backend"
FRONTEND_DIR = PROJECT_ROOT / "frontend"
API_V1_DIR = BACKEND_DIR / "app" / "api" / "v1"
SCHEMAS_DIR = BACKEND_DIR / "app" / "schemas"
FRONTEND_SRC = FRONTEND_DIR / "src"


def _extract_backend_routes() -> set[tuple[str, str]]:
    """Parse all FastAPI v1 router files via AST and return normalized (METHOD, /path) tuples."""
    routes: set[tuple[str, str]] = set()
    http_methods = {"get", "post", "put", "patch", "delete"}

    for py_file in sorted(API_V1_DIR.glob("*.py")):
        if py_file.name in {"__init__.py", "router.py"}:
            continue
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        prefix = ""
        for node in tree.body:
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Name) and target.id == "router":
                        if isinstance(node.value, ast.Call):
                            for kw in node.value.keywords:
                                if kw.arg == "prefix" and isinstance(kw.value, ast.Constant):
                                    prefix = str(kw.value.value)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                for dec in node.decorator_list:
                    if (
                        isinstance(dec, ast.Call)
                        and isinstance(dec.func, ast.Attribute)
                        and isinstance(dec.func.value, ast.Name)
                        and dec.func.value.id == "router"
                        and dec.func.attr in http_methods
                        and dec.args
                        and isinstance(dec.args[0], ast.Constant)
                    ):
                        sub_path = str(dec.args[0].value)
                        full = f"{prefix}{sub_path}"
                        normalized = re.sub(r"\{[^}]+\}", "{param}", full).rstrip("/") or "/"
                        routes.add((dec.func.attr.upper(), normalized))
    return routes


def _extract_pydantic_fields(schema_filename: str, class_name: str) -> set[str]:
    """Parse a Pydantic BaseModel class via AST and return all declared field names."""
    path = SCHEMAS_DIR / schema_filename
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    for node in tree.body:
        if isinstance(node, ast.ClassDef) and node.name == class_name:
            fields: set[str] = set()
            for item in node.body:
                if isinstance(item, ast.AnnAssign) and isinstance(item.target, ast.Name):
                    fields.add(item.target.id)
            return fields
    raise AssertionError(f"Class {class_name} not found in {schema_filename}")


def _extract_ts_interface_fields(interface_name: str) -> set[str]:
    """Extract top-level property names of an exported TypeScript interface from src/types/api.ts."""
    ts_text = (FRONTEND_SRC / "types" / "api.ts").read_text(encoding="utf-8")
    pattern = re.compile(
        rf"export interface {re.escape(interface_name)}\s*\{{(.*?)\n\}}",
        re.DOTALL,
    )
    match = pattern.search(ts_text)
    if not match:
        raise AssertionError(f"TypeScript interface {interface_name} not found in src/types/api.ts")
    body = match.group(1)
    fields: set[str] = set()
    for line in body.splitlines():
        m = re.match(r"^\s{2}([a-zA-Z0-9_]+)\??:", line)
        if m:
            fields.add(m.group(1))
    return fields


class Phase17IntegrationContractTests(unittest.TestCase):
    """Cross-validates FastAPI backend endpoints/schemas against the Next.js frontend service layer."""

    def test_every_frontend_service_endpoint_exists_in_fastapi_routers(self) -> None:
        backend_routes = _extract_backend_routes()
        self.assertGreaterEqual(len(backend_routes), 25)

        services_text = (FRONTEND_SRC / "lib" / "services.ts").read_text(encoding="utf-8")
        client_text = (FRONTEND_SRC / "lib" / "api-client.ts").read_text(encoding="utf-8")

        # Expected frontend -> backend route map used by services.ts and api-client.ts
        expected_frontend_calls = [
            ("POST", "/auth/login"),
            ("POST", "/auth/register-organization"),
            ("POST", "/auth/refresh"),
            ("GET", "/auth/me"),
            ("POST", "/auth/logout"),
            ("POST", "/auth/logout-all"),
            ("GET", "/organizations/current"),
            ("PATCH", "/organizations/current"),
            ("GET", "/roles"),
            ("GET", "/roles/permissions/catalog"),
            ("POST", "/roles"),
            ("PATCH", "/roles/{param}"),
            ("DELETE", "/roles/{param}"),
            ("GET", "/users"),
            ("POST", "/users"),
            ("PATCH", "/users/{param}"),
            ("DELETE", "/users/{param}"),
            ("GET", "/documents"),
            ("GET", "/documents/{param}/status"),
            ("POST", "/documents/upload"),
            ("PATCH", "/documents/{param}"),
            ("POST", "/documents/{param}/reindex"),
            ("DELETE", "/documents/{param}"),
            ("GET", "/documents/{param}/download"),
            ("POST", "/chat/query"),
            ("GET", "/chat/conversations"),
            ("GET", "/chat/conversations/{param}"),
            ("DELETE", "/chat/conversations/{param}"),
            ("GET", "/monitoring/analytics/overview"),
            ("GET", "/monitoring/ai-performance"),
            ("GET", "/monitoring/audit-logs"),
            ("GET", "/monitoring/security-events"),
        ]

        combined_client = services_text + "\n" + client_text
        for method, route in expected_frontend_calls:
            self.assertIn(
                (method, route),
                backend_routes,
                f"Frontend expects {method} {route}, but FastAPI does not define it.",
            )
            # Verify the path stem actually appears in services.ts or api-client.ts
            literal_prefix = route.split("{param}")[0].rstrip("/")
            self.assertIn(
                literal_prefix,
                combined_client,
                f"Expected frontend service path '{literal_prefix}' not found in services/api-client.",
            )

        # Ensure removed broken routes from Phase 16 audit do NOT exist anywhere in frontend/src
        forbidden_stale_routes = [
            "/organizations/current/settings",
            '"/roles/permissions"',
            "/preview`",
        ]
        for ts_file in [*FRONTEND_SRC.rglob("*.ts"), *FRONTEND_SRC.rglob("*.tsx")]:
            content = ts_file.read_text(encoding="utf-8")
            for stale in forbidden_stale_routes:
                self.assertNotIn(
                    stale, content, f"Stale mismatched route '{stale}' found in {ts_file.name}"
                )

    def test_pydantic_and_typescript_dto_field_parity(self) -> None:
        contract_pairs = [
            ("auth.py", "TokenPairResponse", "TokenPairResponse"),
            ("auth.py", "AuthenticatedUserResponse", "AuthUserProfile"),
            ("auth.py", "RegisterOrganizationResponse", "RegisterOrganizationResponse"),
            ("rbac.py", "OrganizationResponse", "OrganizationDetail"),
            ("rbac.py", "PermissionResponse", "PermissionItem"),
            ("rbac.py", "RoleResponse", "RoleItem"),
            ("rbac.py", "UserResponse", "UserItem"),
            ("documents.py", "DocumentResponse", "DocumentItem"),
            ("documents.py", "DocumentListResponse", "DocumentListResponse"),
            ("documents.py", "DocumentStatusResponse", "DocumentStatusResponse"),
            ("chat.py", "ChatQueryResponse", "ChatQueryResponse"),
            ("chat.py", "ConversationListResponse", "ConversationListResponse"),
            ("chat.py", "ConversationDetailResponse", "ConversationDetail"),
            ("monitoring.py", "AnalyticsOverviewResponse", "AnalyticsOverview"),
            ("monitoring.py", "AIPerformanceResponse", "AIPerformanceAnalytics"),
            ("monitoring.py", "AuditLogListResponse", "AuditLogListResponse"),
            ("monitoring.py", "SecurityEventListResponse", "SecurityEventListResponse"),
        ]

        for schema_file, py_cls, ts_iface in contract_pairs:
            py_fields = _extract_pydantic_fields(schema_file, py_cls)
            ts_fields = _extract_ts_interface_fields(ts_iface)
            self.assertEqual(
                py_fields,
                ts_fields,
                f"DTO drift between {schema_file}:{py_cls} and types/api.ts:{ts_iface} "
                f"(missing in TS: {py_fields - ts_fields}, extra in TS: {ts_fields - py_fields})",
            )

    def test_no_stale_properties_broken_imports_or_raw_page_api_calls(self) -> None:
        all_files = [*FRONTEND_SRC.rglob("*.ts"), *FRONTEND_SRC.rglob("*.tsx")]
        stale_identifiers = [
            "user.org_name",
            "user.org_slug",
            "user.role_names",
            "u.role_names",
            "doc.file_type",
            "docRes.documents",
            "ApiError",
        ]
        for ts_file in all_files:
            text = ts_file.read_text(encoding="utf-8")
            rel = ts_file.relative_to(FRONTEND_DIR)
            for ident in stale_identifiers:
                self.assertNotIn(ident, text, f"Stale identifier '{ident}' found in {rel}")

        # All App Router page files must go through typed services.ts (never raw apiRequest/apiFetchBlob)
        for page_file in (FRONTEND_SRC / "app").rglob("page.tsx"):
            text = page_file.read_text(encoding="utf-8")
            rel = page_file.relative_to(FRONTEND_DIR)
            self.assertNotIn("apiRequest(", text, f"Raw apiRequest() bypasses services.ts in {rel}")
            self.assertNotIn(
                "apiFetchBlob(", text, f"Raw apiFetchBlob() bypasses services.ts in {rel}"
            )

    def test_frontend_env_example_cors_and_validation_error_parsing(self) -> None:
        env_example = FRONTEND_DIR / ".env.local.example"
        self.assertTrue(env_example.is_file(), "Missing frontend/.env.local.example")
        env_text = env_example.read_text(encoding="utf-8")
        self.assertIn("NEXT_PUBLIC_API_BASE_URL=/api/v1", env_text)
        self.assertIn("BACKEND_INTERNAL_URL=http://localhost:8000", env_text)

        main_py = (BACKEND_DIR / "app" / "main.py").read_text(encoding="utf-8")
        self.assertIn("CORSMiddleware", main_py)
        self.assertIn('"Authorization"', main_py)
        self.assertIn('"PATCH"', main_py)

        api_client = (FRONTEND_SRC / "lib" / "api-client.ts").read_text(encoding="utf-8")
        self.assertIn("Array.isArray(body?.detail)", api_client)


if __name__ == "__main__":
    unittest.main()
