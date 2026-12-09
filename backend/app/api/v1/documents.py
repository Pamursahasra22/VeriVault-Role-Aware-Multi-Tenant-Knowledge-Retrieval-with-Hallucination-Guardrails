"""Secure tenant-scoped document management HTTP endpoints (/api/v1/documents/*)."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, File, Form, Query, Request, UploadFile, status
from fastapi.responses import FileResponse
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.dependencies import (
    AuthenticatedUser,
    get_tenant_db_session,
    require_permissions,
)
from app.core.config import Settings, get_settings
from app.core.exceptions import ValidationFailedError
from app.core.redis_client import get_redis
from app.schemas.auth import MessageResponse
from app.schemas.documents import (
    DocumentListResponse,
    DocumentResponse,
    DocumentStatusResponse,
    DocumentUpdateRequest,
)
from app.services.document_service import DocumentService
from app.services.storage_service import LocalTenantStorageService

router = APIRouter(prefix="/documents", tags=["Documents"])


def _build_document_service(settings: Settings) -> DocumentService:
    storage = LocalTenantStorageService(settings.upload_storage_dir)
    try:
        redis_client = get_redis()
    except RuntimeError:
        redis_client = None
    return DocumentService(settings=settings, storage=storage, redis_client=redis_client)


def _parse_role_ids_csv(raw_roles: str) -> list[uuid.UUID]:
    parts = [item.strip() for item in raw_roles.split(",") if item.strip()]
    if not parts:
        raise ValidationFailedError("allowed_role_ids must contain at least one valid role UUID.")
    try:
        return [uuid.UUID(item) for item in parts]
    except ValueError as exc:
        raise ValidationFailedError("allowed_role_ids contains an invalid UUID.") from exc


@router.post("/upload", response_model=DocumentResponse, status_code=status.HTTP_202_ACCEPTED)
async def upload_document(
    request: Request,
    file: UploadFile = File(...),
    title: str = Form(..., min_length=2, max_length=300),
    department: str = Form(default="General", min_length=2, max_length=100),
    confidentiality_level: str = Form(default="internal"),
    allowed_role_ids: str = Form(..., description="Comma-separated role UUIDs authorized to read this document"),
    current_user: AuthenticatedUser = Depends(require_permissions("doc:upload")),
    session: AsyncSession = Depends(get_tenant_db_session),
    settings: Settings = Depends(get_settings),
) -> DocumentResponse:
    """Securely upload a PDF, DOCX, TXT, or CSV document with role-based access policies."""
    parsed_roles = _parse_role_ids_csv(allowed_role_ids)
    service = _build_document_service(settings)
    return await service.upload_document(
        session,
        current_user,
        upload=file,
        title=title,
        department=department,
        confidentiality_level=confidentiality_level,
        allowed_role_ids=parsed_roles,
        ip_address=request.client.host if request.client else "unknown",
    )


@router.get("", response_model=DocumentListResponse)
async def list_documents(
    department: str | None = Query(default=None),
    status_filter: str | None = Query(default=None, alias="status"),
    _current_user: AuthenticatedUser = Depends(require_permissions("doc:read")),
    session: AsyncSession = Depends(get_tenant_db_session),
    settings: Settings = Depends(get_settings),
) -> DocumentListResponse:
    """List documents authorized for the current user's organization and role (enforced by RLS)."""
    service = _build_document_service(settings)
    return await service.list_documents(
        session, department=department, status_filter=status_filter
    )


@router.get("/{document_id}", response_model=DocumentResponse)
async def get_document(
    document_id: uuid.UUID,
    _current_user: AuthenticatedUser = Depends(require_permissions("doc:read")),
    session: AsyncSession = Depends(get_tenant_db_session),
    settings: Settings = Depends(get_settings),
) -> DocumentResponse:
    """Get document metadata and authorized roles (RLS blocks unauthorized roles & tenants)."""
    service = _build_document_service(settings)
    return await service.get_document(session, document_id)


@router.get("/{document_id}/status", response_model=DocumentStatusResponse)
async def get_document_status(
    document_id: uuid.UUID,
    _current_user: AuthenticatedUser = Depends(require_permissions("doc:read")),
    session: AsyncSession = Depends(get_tenant_db_session),
    settings: Settings = Depends(get_settings),
) -> DocumentStatusResponse:
    """Poll real-time document ingestion processing status (pending/processing/ready/failed)."""
    service = _build_document_service(settings)
    return await service.get_document_status(session, document_id)


@router.get("/{document_id}/download")
async def download_or_preview_document(
    document_id: uuid.UUID,
    _current_user: AuthenticatedUser = Depends(require_permissions("doc:read")),
    session: AsyncSession = Depends(get_tenant_db_session),
    settings: Settings = Depends(get_settings),
) -> FileResponse:
    """Stream an authorized document inline for PDF preview with sandboxed security headers."""
    service = _build_document_service(settings)
    safe_path, mime_type, safe_filename = await service.get_authorized_file_for_preview(
        session, document_id
    )
    return FileResponse(
        path=safe_path,
        media_type=mime_type,
        headers={
            "Content-Disposition": f'inline; filename="{safe_filename}"',
            "Content-Security-Policy": "sandbox",
            "X-Content-Type-Options": "nosniff",
        },
    )


@router.patch("/{document_id}", response_model=DocumentResponse)
async def update_document(
    document_id: uuid.UUID,
    payload: DocumentUpdateRequest,
    request: Request,
    current_user: AuthenticatedUser = Depends(require_permissions("doc:update")),
    session: AsyncSession = Depends(get_tenant_db_session),
    settings: Settings = Depends(get_settings),
) -> DocumentResponse:
    """Update document metadata, confidentiality level, or authorized roles."""
    service = _build_document_service(settings)
    return await service.update_document(
        session,
        current_user,
        document_id,
        payload,
        ip_address=request.client.host if request.client else "unknown",
    )


@router.delete("/{document_id}", response_model=MessageResponse)
async def delete_document(
    document_id: uuid.UUID,
    request: Request,
    current_user: AuthenticatedUser = Depends(require_permissions("doc:delete")),
    session: AsyncSession = Depends(get_tenant_db_session),
    settings: Settings = Depends(get_settings),
) -> MessageResponse:
    """Delete a document, cascade its vector chunks and policies, and remove its stored file."""
    service = _build_document_service(settings)
    await service.delete_document(
        session,
        current_user,
        document_id,
        ip_address=request.client.host if request.client else "unknown",
    )
    return MessageResponse(message="Document deleted successfully.")


@router.post(
    "/{document_id}/reindex",
    response_model=DocumentStatusResponse,
    status_code=status.HTTP_202_ACCEPTED,
)
async def reindex_document(
    document_id: uuid.UUID,
    request: Request,
    current_user: AuthenticatedUser = Depends(require_permissions("doc:update")),
    session: AsyncSession = Depends(get_tenant_db_session),
    settings: Settings = Depends(get_settings),
) -> DocumentStatusResponse:
    """Re-enqueue an authorized document for fresh chunking and pgvector embedding."""
    service = _build_document_service(settings)
    return await service.enqueue_reindex(
        session,
        current_user,
        document_id,
        ip_address=request.client.host if request.client else "unknown",
    )
