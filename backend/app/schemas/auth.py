"""Pydantic v2 request and response schemas for authentication and organization onboarding."""

from __future__ import annotations

import uuid
from datetime import datetime

from pydantic import BaseModel, EmailStr, Field, field_validator

from app.core.security import normalize_org_slug, validate_password_strength


class RegisterOrganizationRequest(BaseModel):
    organization_name: str = Field(min_length=2, max_length=200)
    organization_slug: str = Field(min_length=3, max_length=63)
    admin_full_name: str = Field(min_length=2, max_length=200)
    admin_email: EmailStr
    admin_password: str = Field(min_length=12, max_length=128)
    department: str = Field(default="Administration", min_length=2, max_length=100)

    @field_validator("organization_slug")
    @classmethod
    def check_slug(cls, value: str) -> str:
        return normalize_org_slug(value)

    @field_validator("admin_password")
    @classmethod
    def check_password(cls, value: str) -> str:
        ok, errors = validate_password_strength(value)
        if not ok:
            raise ValueError(" ".join(errors))
        return value


class LoginRequest(BaseModel):
    organization_slug: str = Field(min_length=3, max_length=63)
    email: EmailStr
    password: str = Field(min_length=1, max_length=128)

    @field_validator("organization_slug")
    @classmethod
    def check_slug(cls, value: str) -> str:
        return normalize_org_slug(value)


class RefreshTokenRequest(BaseModel):
    refresh_token: str = Field(min_length=20)


class LogoutRequest(BaseModel):
    refresh_token: str | None = None


class TokenPairResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    expires_in: int


class AuthenticatedUserResponse(BaseModel):
    user_id: uuid.UUID
    organization_id: uuid.UUID
    organization_slug: str | None = None
    email: EmailStr
    full_name: str
    department: str
    role_id: uuid.UUID
    role_name: str
    is_org_admin: bool
    permissions: list[str]
    last_login_at: datetime | None = None


class RegisterOrganizationResponse(BaseModel):
    organization_id: uuid.UUID
    organization_name: str
    organization_slug: str
    seeded_roles: list[str]
    admin_user: AuthenticatedUserResponse
    tokens: TokenPairResponse


class MessageResponse(BaseModel):
    message: str
