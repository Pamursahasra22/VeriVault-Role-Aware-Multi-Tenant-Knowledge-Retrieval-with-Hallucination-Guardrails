"""Pure RBAC authorization engine, anti-escalation guards, and org-settings invariants."""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from typing import Iterable

from app.core.exceptions import AuthorizationError, ConflictError, ValidationFailedError
from app.services.role_templates import ALL_PERMISSION_CODES

VALID_PERMISSION_SET: frozenset[str] = frozenset(ALL_PERMISSION_CODES)
PRIVILEGED_PERMISSIONS: frozenset[str] = frozenset(
    {"org:manage", "user:manage", "role:manage", "audit:read", "security:read"}
)


@dataclass(frozen=True)
class AccessDecision:
    allowed: bool
    missing_permissions: tuple[str, ...] = ()
    reason: str = ""


def evaluate_permissions(
    user_permissions: Iterable[str],
    required_permissions: Iterable[str],
    *,
    is_org_admin: bool = False,
    require_all: bool = True,
) -> AccessDecision:
    """Evaluate whether a user's live permissions satisfy a route's requirements."""
    required = tuple(required_permissions)
    if not required:
        return AccessDecision(allowed=True)

    if is_org_admin:
        return AccessDecision(allowed=True)

    held = set(user_permissions)
    missing = tuple(perm for perm in required if perm not in held)

    if require_all:
        if not missing:
            return AccessDecision(allowed=True)
        return AccessDecision(
            allowed=False,
            missing_permissions=missing,
            reason=f"Missing required permissions: {', '.join(missing)}",
        )

    # require_any mode
    if len(missing) < len(required):
        return AccessDecision(allowed=True)
    return AccessDecision(
        allowed=False,
        missing_permissions=required,
        reason=f"Requires at least one of: {', '.join(required)}",
    )


def validate_permission_codes(codes: Iterable[str]) -> tuple[str, ...]:
    """Validate and deduplicate requested permission codes against the global catalog."""
    cleaned = tuple(sorted({c.strip() for c in codes if c.strip()}))
    invalid = [c for c in cleaned if c not in VALID_PERMISSION_SET]
    if invalid:
        raise ValidationFailedError(
            f"Unknown permission codes: {', '.join(invalid)}",
            details={"invalid_permissions": invalid},
        )
    return cleaned


def validate_role_mutation(
    *,
    actor_is_admin: bool,
    target_is_system_role: bool,
    target_is_admin_role: bool,
    requested_is_admin_role: bool,
    requested_permissions: Iterable[str],
    rename_requested: bool = False,
) -> tuple[str, ...]:
    """Prevent privilege escalation and accidental corruption of built-in system roles."""
    perms = validate_permission_codes(requested_permissions)

    if not actor_is_admin:
        if requested_is_admin_role or any(p in PRIVILEGED_PERMISSIONS for p in perms):
            raise AuthorizationError(
                "Only Organization Admins may assign administrative flags or privileged permissions."
            )

    if target_is_system_role and rename_requested:
        raise ConflictError("Built-in system roles cannot be renamed.")

    if target_is_system_role and target_is_admin_role:
        if not requested_is_admin_role or "role:manage" not in perms or "user:manage" not in perms:
            raise ConflictError(
                "Built-in administrative roles must retain admin privileges, role:manage, and user:manage."
            )

    return perms


def validate_role_deletion(*, is_system_role: bool, assigned_user_count: int) -> None:
    """Block deleting built-in system roles or roles currently assigned to users."""
    if is_system_role:
        raise ConflictError("Built-in system roles cannot be deleted.")
    if assigned_user_count > 0:
        raise ConflictError(
            f"Cannot delete role while assigned to {assigned_user_count} user(s). Reassign users first."
        )


def validate_user_mutation(
    *,
    actor_user_id: uuid.UUID,
    target_user_id: uuid.UUID,
    target_currently_admin: bool,
    active_admin_count: int,
    new_is_active: bool | None,
    new_role_is_admin: bool | None,
) -> bool:
    """Enforce anti-lockout rules and report whether the target user's tokens must be revoked."""
    if actor_user_id == target_user_id:
        if new_is_active is False:
            raise ConflictError("Administrators cannot deactivate their own account.")
        if target_currently_admin and new_role_is_admin is False:
            raise ConflictError("Administrators cannot demote their own administrative role.")

    losing_admin = target_currently_admin and (
        new_is_active is False or new_role_is_admin is False
    )
    if losing_admin and active_admin_count <= 1:
        raise ConflictError(
            "Organization must retain at least one active administrator account."
        )

    # Return True when security posture changes require immediate JWT/refresh revocation
    return (new_is_active is False) or (new_role_is_admin is not None)


def validate_org_guardrail_settings(settings: dict[str, object]) -> dict[str, float | int]:
    """Validate per-organization hallucination guardrail settings strictly within safe bounds."""
    defaults: dict[str, float | int] = {
        "min_faithfulness_score": 0.85,
        "max_contradiction_probability": 0.50,
        "min_entailment_probability": 0.60,
        "max_regeneration_attempts": 2,
    }
    merged: dict[str, float | int] = dict(defaults)

    float_keys = (
        "min_faithfulness_score",
        "max_contradiction_probability",
        "min_entailment_probability",
    )
    for key in float_keys:
        if key in settings:
            try:
                val = float(settings[key])  # type: ignore[arg-type]
            except (TypeError, ValueError) as exc:
                raise ValidationFailedError(f"{key} must be a numeric probability.") from exc
            if not (0.0 <= val <= 1.0):
                raise ValidationFailedError(f"{key} must be between 0.0 and 1.0.")
            merged[key] = round(val, 4)

    if "max_regeneration_attempts" in settings:
        try:
            retries = int(settings["max_regeneration_attempts"])  # type: ignore[arg-type]
        except (TypeError, ValueError) as exc:
            raise ValidationFailedError("max_regeneration_attempts must be an integer.") from exc
        if not (0 <= retries <= 5):
            raise ValidationFailedError("max_regeneration_attempts must be between 0 and 5.")
        merged["max_regeneration_attempts"] = retries

    return merged
