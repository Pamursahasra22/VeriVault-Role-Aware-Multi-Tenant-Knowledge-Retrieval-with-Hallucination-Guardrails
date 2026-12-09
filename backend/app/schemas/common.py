"""Shared Pydantic v2 schemas for standardized errors and health probes."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field


class ErrorDetail(BaseModel):
    code: str
    message: str
    request_id: str
    details: dict[str, Any] | None = None


class ErrorEnvelope(BaseModel):
    error: ErrorDetail


class LivenessResponse(BaseModel):
    status: Literal["ok"] = "ok"
    service: str
    environment: str


class ComponentHealth(BaseModel):
    status: Literal["healthy", "degraded", "unhealthy"]
    details: dict[str, Any] = Field(default_factory=dict)


class ReadinessResponse(BaseModel):
    status: Literal["ready", "degraded", "not_ready"]
    service: str
    components: dict[str, ComponentHealth]
