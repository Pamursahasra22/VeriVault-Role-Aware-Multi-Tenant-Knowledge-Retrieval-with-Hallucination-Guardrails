"""Pydantic v2 schemas for Organization, Role, Permission, and User RBAC management."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, EmailStr, Field, field_validator

from app.core.security import validate_password_strength


class OrganizationGuardrailSettings(BaseModel):
    min_faithfulness_score: float = Field(default=0.85, ge=0.0, le=1.0)
    max_contradiction_probability: float = Field(default=0.50, ge=0.0, le=1.0)
    min_entailment_probability: float = Field(default=0.60, ge=0.0, le=1.0)
    max_regeneration_attempts: int = Field(default=2, ge=0, le=5)


class OrganizationResponse(BaseModel):
    id: uuid.UUID
    name: str
    slug: str
    is_active: bool
    settings: dict[str, Any]
    created_at: datetime
    updated_at: datetime


class UpdateOrganizationRequest(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=200)
    settings: OrganizationGuardrailSettings | None = None


class PermissionResponse(BaseModel):
    id: uuid.UUID
    code: str
    category: str
    description: str


class RoleResponse(BaseModel):
    id: uuid.UUID
    organization_id: uuid.UUID
    name: str
    description: str
    is_system_role: bool
    is_admin_role: bool
    permissions: list[str]
    user_count: int = 0
    created_at: datetime


class CreateRoleRequest(BaseModel):
    name: str = Field(min_length=2, max_length=100)
    description: str = Field(default="", max_length=500)
    is_admin_role: bool = False
    permission_codes: list[str] = Field(min_length=1)


class UpdateRoleRequest(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=100)
    description: str | None = Field(default=None, max_length=500)
    is_admin_role: bool | None = None
    permission_codes: list[str] | None = None


class UserResponse(BaseModel):
    id: uuid.UUID
    organization_id: uuid.UUID
    email: EmailStr
    full_name: str
    department: str
    role_id: uuid.UUID
    role_name: str
    is_active: bool
    last_login_at: datetime | None = None
    created_at: datetime


class CreateUserRequest(BaseModel):
    email: EmailStr
    full_name: str = Field(min_length=2, max_length=200)
    password: str = Field(min_length=12, max_length=128)
    department: str = Field(default="General", min_length=2, max_length=100)
    role_id: uuid.UUID

    @field_validator("password")
    @classmethod
    def check_password(cls, value: str) -> str:
        ok, errors = validate_password_strength(value)
        if not ok:
            raise ValueError(" ".join(errors))
        return value


class UpdateUserRequest(BaseModel):
    full_name: str | None = Field(default=None, min_length=2, max_length=200)
    department: str | None = Field(default=None, min_length=2, max_length=100)
    role_id: uuid.UUID | None = None
    is_active: bool | None = None
