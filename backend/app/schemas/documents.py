"""Pydantic v2 schemas for secure document upload, metadata, policies, and status tracking."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

ConfidentialityLevel = Literal["public", "internal", "confidential", "restricted"]
DocumentStatus = Literal["pending", "processing", "ready", "failed"]


class DocumentResponse(BaseModel):
    id: uuid.UUID
    organization_id: uuid.UUID
    uploaded_by: uuid.UUID | None = None
    title: str
    original_filename: str
    mime_type: str
    file_size_bytes: int
    sha256_hash: str
    department: str
    confidentiality_level: ConfidentialityLevel
    status: DocumentStatus
    error_message: str | None = None
    chunk_count: int
    injection_risk_flagged: bool
    allowed_role_ids: list[uuid.UUID]
    created_at: datetime
    updated_at: datetime


class DocumentStatusResponse(BaseModel):
    document_id: uuid.UUID
    status: DocumentStatus
    chunk_count: int
    injection_risk_flagged: bool
    error_message: str | None = None
    updated_at: datetime


class DocumentUpdateRequest(BaseModel):
    title: str | None = Field(default=None, min_length=2, max_length=300)
    department: str | None = Field(default=None, min_length=2, max_length=100)
    confidentiality_level: ConfidentialityLevel | None = None
    allowed_role_ids: list[uuid.UUID] | None = Field(default=None, min_length=1)


class DocumentListResponse(BaseModel):
    items: list[DocumentResponse]
    total: int
