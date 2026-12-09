"""Phase 6 Automated Tests: RBAC Permission Evaluation, Anti-Escalation, Anti-Lockout & Tenant Isolation."""

from __future__ import annotations

import ast
import sys
import unittest
import uuid
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
BACKEND_ROOT = PROJECT_ROOT / "backend"
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from app.core.exceptions import (  # noqa: E402
    AuthorizationError,
    ConflictError,
    ValidationFailedError,
)
from app.core.rbac import (  # noqa: E402
    evaluate_permissions,
    validate_org_guardrail_settings,
    validate_permission_codes,
    validate_role_deletion,
    validate_role_mutation,
    validate_user_mutation,
)


class TestPhase6RBACAndTenancy(unittest.TestCase):
    """Verify RBAC permission engine, privilege escalation defenses, lockout guards, and router wiring."""

    def test_evaluate_permissions_enforces_role_boundaries(self) -> None:
        hr_perms = frozenset({"doc:read", "doc:upload", "doc:update", "chat:query"})

        # Allowed for HR
        ok = evaluate_permissions(hr_perms, ("doc:read", "doc:upload"), is_org_admin=False)
        self.assertTrue(ok.allowed)
        self.assertEqual(ok.missing_permissions, ())

        # Denied when HR attempts admin audit or user management
        denied = evaluate_permissions(hr_perms, ("audit:read", "user:manage"), is_org_admin=False)
        self.assertFalse(denied.allowed)
        self.assertEqual(set(denied.missing_permissions), {"audit:read", "user:manage"})

        # require_all=False (any-of) succeeds if at least one matches
        any_ok = evaluate_permissions(
            hr_perms, ("audit:read", "doc:upload"), is_org_admin=False, require_all=False
        )
        self.assertTrue(any_ok.allowed)

        # Organization Admin passes all tenant route checks
        admin_ok = evaluate_permissions(frozenset(), ("audit:read", "role:manage"), is_org_admin=True)
        self.assertTrue(admin_ok.allowed)

    def test_role_mutation_blocks_privilege_escalation_and_system_role_corruption(self) -> None:
        # 1. Unknown permission code rejected
        with self.assertRaises(ValidationFailedError):
            validate_permission_codes(["doc:read", "super:drop_database"])

        # 2. Non-admin cannot create an admin role or grant privileged permissions
        with self.assertRaises(AuthorizationError):
            validate_role_mutation(
                actor_is_admin=False,
                target_is_system_role=False,
                target_is_admin_role=False,
                requested_is_admin_role=True,
                requested_permissions=["doc:read"],
            )
        with self.assertRaises(AuthorizationError):
            validate_role_mutation(
                actor_is_admin=False,
                target_is_system_role=False,
                target_is_admin_role=False,
                requested_is_admin_role=False,
                requested_permissions=["doc:read", "role:manage"],
            )

        # 3. Built-in system roles cannot be renamed
        with self.assertRaises(ConflictError):
            validate_role_mutation(
                actor_is_admin=True,
                target_is_system_role=True,
                target_is_admin_role=False,
                requested_is_admin_role=False,
                requested_permissions=["doc:read", "chat:query"],
                rename_requested=True,
            )

        # 4. Built-in admin roles cannot be stripped of role:manage / user:manage
        with self.assertRaises(ConflictError):
            validate_role_mutation(
                actor_is_admin=True,
                target_is_system_role=True,
                target_is_admin_role=True,
                requested_is_admin_role=True,
                requested_permissions=["doc:read"],
            )

        # 5. Valid custom role created by Org Admin succeeds cleanly
        perms = validate_role_mutation(
            actor_is_admin=True,
            target_is_system_role=False,
            target_is_admin_role=False,
            requested_is_admin_role=False,
            requested_permissions=["doc:read", "chat:query", "doc:read"],
        )
        self.assertEqual(perms, ("chat:query", "doc:read"))

    def test_role_deletion_blocks_system_roles_and_assigned_roles(self) -> None:
        with self.assertRaises(ConflictError):
            validate_role_deletion(is_system_role=True, assigned_user_count=0)
        with self.assertRaises(ConflictError):
            validate_role_deletion(is_system_role=False, assigned_user_count=3)
        # Unassigned custom role is safe to delete
        validate_role_deletion(is_system_role=False, assigned_user_count=0)

    def test_user_mutation_prevents_self_lockout_and_last_admin_removal(self) -> None:
        admin_a = uuid.uuid4()
        admin_b = uuid.uuid4()
        employee = uuid.uuid4()

        # Admin cannot deactivate themselves
        with self.assertRaises(ConflictError):
            validate_user_mutation(
                actor_user_id=admin_a,
                target_user_id=admin_a,
                target_currently_admin=True,
                active_admin_count=2,
                new_is_active=False,
                new_role_is_admin=None,
            )

        # Admin cannot demote themselves
        with self.assertRaises(ConflictError):
            validate_user_mutation(
                actor_user_id=admin_a,
                target_user_id=admin_a,
                target_currently_admin=True,
                active_admin_count=2,
                new_is_active=None,
                new_role_is_admin=False,
            )

        # Cannot deactivate the organization's last active admin
        with self.assertRaises(ConflictError):
            validate_user_mutation(
                actor_user_id=admin_b,
                target_user_id=admin_a,
                target_currently_admin=True,
                active_admin_count=1,
                new_is_active=False,
                new_role_is_admin=None,
            )

        # Changing an employee's role succeeds and signals token revocation (True)
        revoke_on_role_change = validate_user_mutation(
            actor_user_id=admin_a,
            target_user_id=employee,
            target_currently_admin=False,
            active_admin_count=1,
            new_is_active=None,
            new_role_is_admin=False,
        )
        self.assertTrue(revoke_on_role_change)

        # Updating only department/name does not force token revocation (False)
        revoke_on_profile_edit = validate_user_mutation(
            actor_user_id=admin_a,
            target_user_id=employee,
            target_currently_admin=False,
            active_admin_count=1,
            new_is_active=None,
            new_role_is_admin=None,
        )
        self.assertFalse(revoke_on_profile_edit)

    def test_org_guardrail_settings_validation(self) -> None:
        valid = validate_org_guardrail_settings(
            {
                "min_faithfulness_score": 0.9,
                "max_contradiction_probability": 0.35,
                "min_entailment_probability": 0.65,
                "max_regeneration_attempts": 3,
            }
        )
        self.assertEqual(valid["min_faithfulness_score"], 0.9)
        self.assertEqual(valid["max_regeneration_attempts"], 3)

        with self.assertRaises(ValidationFailedError):
            validate_org_guardrail_settings({"min_faithfulness_score": 1.2})
        with self.assertRaises(ValidationFailedError):
            validate_org_guardrail_settings({"max_regeneration_attempts": 10})

    def test_all_phase6_modules_parse_cleanly_and_never_accept_client_org_id(self) -> None:
        phase6_files = (
            BACKEND_ROOT / "app" / "core" / "rbac.py",
            BACKEND_ROOT / "app" / "schemas" / "rbac.py",
            BACKEND_ROOT / "app" / "services" / "rbac_service.py",
            BACKEND_ROOT / "app" / "api" / "dependencies.py",
            BACKEND_ROOT / "app" / "api" / "v1" / "organizations.py",
            BACKEND_ROOT / "app" / "api" / "v1" / "roles.py",
            BACKEND_ROOT / "app" / "api" / "v1" / "users.py",
            BACKEND_ROOT / "app" / "api" / "v1" / "router.py",
        )
        for py_file in phase6_files:
            self.assertTrue(py_file.is_file(), f"Missing Phase 6 file: {py_file}")
            ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))

        # Verify request schemas never allow clients to spoof organization_id
        schema_tree = ast.parse((BACKEND_ROOT / "app" / "schemas" / "rbac.py").read_text(encoding="utf-8"))
        request_classes = {"UpdateOrganizationRequest", "CreateRoleRequest", "UpdateRoleRequest", "CreateUserRequest", "UpdateUserRequest"}
        for node in ast.walk(schema_tree):
            if isinstance(node, ast.ClassDef) and node.name in request_classes:
                field_names = {
                    stmt.target.id
                    for stmt in node.body
                    if isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name)
                }
                self.assertNotIn(
                    "organization_id",
                    field_names,
                    f"{node.name} must NOT accept organization_id from untrusted client payloads",
                )

        # Verify all three routers are mounted in /api/v1/router.py
        router_src = (BACKEND_ROOT / "app" / "api" / "v1" / "router.py").read_text(encoding="utf-8")
        for subrouter in ("organizations.router", "roles.router", "users.router"):
            self.assertIn(f"api_router.include_router({subrouter})", router_src)


if __name__ == "__main__":
    unittest.main()
