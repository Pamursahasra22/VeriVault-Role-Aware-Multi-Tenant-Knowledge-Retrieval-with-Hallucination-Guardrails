"""Default enterprise RBAC role templates seeded for every newly registered organization."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class DefaultRoleTemplate:
    name: str
    description: str
    is_admin_role: bool
    permission_codes: tuple[str, ...]


ALL_PERMISSION_CODES: tuple[str, ...] = (
    "org:manage",
    "user:read",
    "user:manage",
    "role:read",
    "role:manage",
    "doc:read",
    "doc:upload",
    "doc:update",
    "doc:delete",
    "chat:query",
    "audit:read",
    "security:read",
    "analytics:read",
)

DEFAULT_ORGANIZATION_ROLES: tuple[DefaultRoleTemplate, ...] = (
    DefaultRoleTemplate(
        name="Super Admin",
        description="Full platform and governance authority within the organization.",
        is_admin_role=True,
        permission_codes=ALL_PERMISSION_CODES,
    ),
    DefaultRoleTemplate(
        name="Organization Admin",
        description="Manages organization settings, users, roles, documents, and audit monitoring.",
        is_admin_role=True,
        permission_codes=ALL_PERMISSION_CODES,
    ),
    DefaultRoleTemplate(
        name="HR",
        description="Manages and queries HR policies, employee handbooks, and onboarding documents.",
        is_admin_role=False,
        permission_codes=("doc:read", "doc:upload", "doc:update", "chat:query"),
    ),
    DefaultRoleTemplate(
        name="Finance",
        description="Manages and queries financial statements, budgets, and compliance documents.",
        is_admin_role=False,
        permission_codes=("doc:read", "doc:upload", "doc:update", "chat:query"),
    ),
    DefaultRoleTemplate(
        name="Engineering",
        description="Manages and queries technical architecture, RFCs, and engineering runbooks.",
        is_admin_role=False,
        permission_codes=("doc:read", "doc:upload", "doc:update", "chat:query"),
    ),
    DefaultRoleTemplate(
        name="General Employee",
        description="Reads and queries organization-wide authorized knowledge documents.",
        is_admin_role=False,
        permission_codes=("doc:read", "chat:query"),
    ),
)
