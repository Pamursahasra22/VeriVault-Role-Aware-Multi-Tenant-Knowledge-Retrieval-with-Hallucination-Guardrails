"""Secure tenant-scoped document upload, SHA-256 deduplication, policy management, and queue dispatch."""

from __future__ import annotations

import json
import uuid
from pathlib import Path
from typing import Any

from fastapi import UploadFile
from sqlalchemy import delete, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.dependencies import AuthenticatedUser
from app.core.config import Settings
from app.core.exceptions import ConflictError, NotFoundError, ValidationFailedError
from app.core.file_security import (
    ALLOWED_CONFIDENTIALITY_LEVELS,
    sanitize_display_filename,
    validate_uploaded_file_bytes,
)
from app.db.rls import apply_rls_context
from app.db.session import get_app_session_factory
from app.models.entities import (
    AuditLog,
    Document,
    DocumentAccessPolicy,
    DocumentChunk,
    Role,
    SecurityEvent,
)
from app.schemas.documents import (
    DocumentListResponse,
    DocumentResponse,
    DocumentStatusResponse,
    DocumentUpdateRequest,
)
from app.services.storage_service import LocalTenantStorageService

INGESTION_QUEUE_KEY = "sentinelrag:ingestion:queue"
READ_CHUNK_BYTES = 64 * 1024  # 64 KiB streaming read chunks


async def read_upload_with_size_limit(upload: UploadFile, max_bytes: int) -> bytes:
    """Stream-read an uploaded file while aborting immediately if it exceeds max_bytes."""
    buffer = bytearray()
    while True:
        chunk = await upload.read(READ_CHUNK_BYTES)
        if not chunk:
            break
        buffer.extend(chunk)
        if len(buffer) > max_bytes:
            max_mb = round(max_bytes / (1024 * 1024), 2)
            raise ValidationFailedError(f"File exceeds maximum allowed size of {max_mb} MB.")
    return bytes(buffer)


class DocumentService:
    """Manages secure document lifecycle strictly inside PostgreSQL RLS tenant sessions."""

    def __init__(
        self,
        settings: Settings,
        storage: LocalTenantStorageService,
        redis_client: Any | None = None,
    ) -> None:
        self._settings = settings
        self._storage = storage
        self._redis = redis_client

    async def _record_malicious_upload_event(
        self,
        actor: AuthenticatedUser,
        filename: str,
        reason: str,
        ip_address: str | None,
    ) -> None:
        """Persist a rejected/suspicious upload attempt in its own committed transaction."""
        factory = get_app_session_factory()
        async with factory() as sec_session:
            async with sec_session.begin():
                await apply_rls_context(sec_session, actor.to_rls_context())
                sec_session.add(
                    SecurityEvent(
                        organization_id=actor.org_id,
                        user_id=actor.user_id,
                        event_type="malicious_upload",
                        severity="medium",
                        description=reason,
                        ip_address=ip_address,
                        event_metadata={"raw_filename": filename[:200]},
                    )
                )

    async def _validate_org_role_ids(
        self, session: AsyncSession, role_ids: list[uuid.UUID]
    ) -> list[uuid.UUID]:
        unique_ids = list(dict.fromkeys(role_ids))
        if not unique_ids:
            raise ValidationFailedError("At least one allowed_role_id must be specified.")
        found_ids = set(
            (await session.execute(select(Role.id).where(Role.id.in_(unique_ids)))).scalars().all()
        )
        missing = [str(rid) for rid in unique_ids if rid not in found_ids]
        if missing:
            raise ValidationFailedError(
                "One or more allowed_role_ids do not exist in your organization.",
                details={"invalid_role_ids": missing},
            )
        return unique_ids

    async def _policies_map(
        self, session: AsyncSession, doc_ids: list[uuid.UUID]
    ) -> dict[uuid.UUID, list[uuid.UUID]]:
        if not doc_ids:
            return {}
        rows = (
            await session.execute(
                select(DocumentAccessPolicy.document_id, DocumentAccessPolicy.role_id).where(
                    DocumentAccessPolicy.document_id.in_(doc_ids),
                    DocumentAccessPolicy.can_read.is_(True),
                )
            )
        ).all()
        mapping: dict[uuid.UUID, list[uuid.UUID]] = {did: [] for did in doc_ids}
        for doc_id, role_id in rows:
            mapping.setdefault(doc_id, []).append(role_id)
        return mapping

    @staticmethod
    def _to_response(doc: Document, allowed_role_ids: list[uuid.UUID]) -> DocumentResponse:
        return DocumentResponse(
            id=doc.id,
            organization_id=doc.organization_id,
            uploaded_by=doc.uploaded_by,
            title=doc.title,
            original_filename=doc.original_filename,
            mime_type=doc.mime_type,
            file_size_bytes=doc.file_size_bytes,
            sha256_hash=doc.sha256_hash,
            department=doc.department,
            confidentiality_level=doc.confidentiality_level,  # type: ignore[arg-type]
            status=doc.status,  # type: ignore[arg-type]
            error_message=doc.error_message,
            chunk_count=doc.chunk_count,
            injection_risk_flagged=doc.injection_risk_flagged,
            allowed_role_ids=allowed_role_ids,
            created_at=doc.created_at,
            updated_at=doc.updated_at,
        )

    async def upload_document(
        self,
        session: AsyncSession,
        actor: AuthenticatedUser,
        *,
        upload: UploadFile,
        title: str,
        department: str,
        confidentiality_level: str,
        allowed_role_ids: list[uuid.UUID],
        ip_address: str | None = None,
    ) -> DocumentResponse:
        """Validate, deduplicate, confine to tenant storage, persist policies, and enqueue ingestion."""
        if confidentiality_level not in ALLOWED_CONFIDENTIALITY_LEVELS:
            raise ValidationFailedError(
                f"Invalid confidentiality_level '{confidentiality_level}'."
            )

        raw_filename = upload.filename or "unnamed"
        try:
            content = await read_upload_with_size_limit(
                upload, self._settings.max_upload_file_size_bytes
            )
            file_info = validate_uploaded_file_bytes(
                filename=raw_filename,
                content=content,
                max_size_bytes=self._settings.max_upload_file_size_bytes,
                allowed_extensions=self._settings.allowed_extensions_set,
            )
        except ValidationFailedError as exc:
            await self._record_malicious_upload_event(actor, raw_filename, exc.message, ip_address)
            raise

        verified_roles = await self._validate_org_role_ids(session, allowed_role_ids)

        # Per-tenant SHA-256 duplicate detection (RLS scopes query strictly to actor.org_id)
        existing_id = await session.scalar(
            select(Document.id).where(Document.sha256_hash == file_info.sha256_hash)
        )
        if existing_id is not None:
            raise ConflictError(
                "An identical document (matching SHA-256 hash) already exists in your organization.",
                details={"existing_document_id": str(existing_id)},
            )

        document_id = uuid.uuid4()
        saved_path = self._storage.save_document(
            org_id=actor.org_id,
            document_id=document_id,
            extension=file_info.extension,
            content=content,
        )

        doc = Document(
            id=document_id,
            organization_id=actor.org_id,
            uploaded_by=actor.user_id,
            title=title.strip() or file_info.sanitized_filename,
            original_filename=file_info.sanitized_filename,
            mime_type=file_info.canonical_mime_type,
            file_size_bytes=file_info.file_size_bytes,
            sha256_hash=file_info.sha256_hash,
            storage_path=str(saved_path),
            department=department.strip() or "General",
            confidentiality_level=confidentiality_level,
            status="pending",
        )
        session.add(doc)

        try:
            await session.flush()
            for role_id in verified_roles:
                session.add(
                    DocumentAccessPolicy(
                        organization_id=actor.org_id,
                        document_id=doc.id,
                        role_id=role_id,
                        can_read=True,
                    )
                )
            session.add(
                AuditLog(
                    organization_id=actor.org_id,
                    user_id=actor.user_id,
                    action="document.uploaded",
                    resource_type="document",
                    resource_id=doc.id,
                    status="success",
                    ip_address=ip_address,
                    details={
                        "title": doc.title,
                        "mime_type": doc.mime_type,
                        "file_size_bytes": doc.file_size_bytes,
                        "sha256_hash": doc.sha256_hash,
                        "department": doc.department,
                        "confidentiality_level": doc.confidentiality_level,
                        "allowed_role_count": len(verified_roles),
                    },
                )
            )
            await session.flush()
        except IntegrityError as exc:
            self._storage.delete_document(str(saved_path))
            raise ConflictError(
                "An identical document (matching SHA-256 hash) already exists in your organization."
            ) from exc
        except Exception:
            self._storage.delete_document(str(saved_path))
            raise

        # Enqueue asynchronous extraction/chunking/embedding job for Phases 8–9
        if self._redis is not None:
            job_payload = json.dumps(
                {
                    "document_id": str(doc.id),
                    "organization_id": str(actor.org_id),
                    "uploaded_by": str(actor.user_id),
                }
            )
            await self._redis.rpush(INGESTION_QUEUE_KEY, job_payload)

        return self._to_response(doc, verified_roles)

    async def list_documents(
        self,
        session: AsyncSession,
        *,
        department: str | None = None,
        status_filter: str | None = None,
    ) -> DocumentListResponse:
        """List documents authorized for the current user's org and role (enforced by PostgreSQL RLS)."""
        stmt = select(Document).order_by(Document.created_at.desc())
        if department:
            stmt = stmt.where(Document.department == department)
        if status_filter:
            stmt = stmt.where(Document.status == status_filter)

        docs = (await session.execute(stmt)).scalars().all()
        policies = await self._policies_map(session, [d.id for d in docs])
        items = [self._to_response(d, policies.get(d.id, [])) for d in docs]
        return DocumentListResponse(items=items, total=len(items))

    async def get_document(self, session: AsyncSession, document_id: uuid.UUID) -> DocumentResponse:
        doc = await session.scalar(select(Document).where(Document.id == document_id))
        if doc is None:
            raise NotFoundError("Document not found or you are not authorized to access it.")
        policies = await self._policies_map(session, [doc.id])
        return self._to_response(doc, policies.get(doc.id, []))

    async def get_document_status(
        self, session: AsyncSession, document_id: uuid.UUID
    ) -> DocumentStatusResponse:
        doc = await session.scalar(select(Document).where(Document.id == document_id))
        if doc is None:
            raise NotFoundError("Document not found or you are not authorized to access it.")
        return DocumentStatusResponse(
            document_id=doc.id,
            status=doc.status,  # type: ignore[arg-type]
            chunk_count=doc.chunk_count,
            injection_risk_flagged=doc.injection_risk_flagged,
            error_message=doc.error_message,
            updated_at=doc.updated_at,
        )

    async def get_authorized_file_for_preview(
        self, session: AsyncSession, document_id: uuid.UUID
    ) -> tuple[Path, str, str]:
        """Resolve confined disk path for an authorized document (RLS blocks unauthorized roles)."""
        doc = await session.scalar(select(Document).where(Document.id == document_id))
        if doc is None:
            raise NotFoundError("Document not found or you are not authorized to access it.")
        safe_path = self._storage.resolve_readable_path(doc.storage_path)
        safe_name = sanitize_display_filename(doc.original_filename)
        return safe_path, doc.mime_type, safe_name

    async def update_document(
        self,
        session: AsyncSession,
        actor: AuthenticatedUser,
        document_id: uuid.UUID,
        payload: DocumentUpdateRequest,
        *,
        ip_address: str | None = None,
    ) -> DocumentResponse:
        doc = await session.scalar(select(Document).where(Document.id == document_id))
        if doc is None:
            raise NotFoundError("Document not found or you are not authorized to modify it.")

        chunk_updates: dict[str, Any] = {}
        if payload.title is not None:
            doc.title = payload.title.strip()
        if payload.department is not None:
            doc.department = payload.department.strip()
            chunk_updates["department"] = doc.department
        if payload.confidentiality_level is not None:
            doc.confidentiality_level = payload.confidentiality_level
            chunk_updates["confidentiality_level"] = doc.confidentiality_level

        if chunk_updates:
            await session.execute(
                update(DocumentChunk)
                .where(DocumentChunk.document_id == doc.id)
                .values(**chunk_updates)
            )

        if payload.allowed_role_ids is not None:
            verified_roles = await self._validate_org_role_ids(session, payload.allowed_role_ids)
            await session.execute(
                delete(DocumentAccessPolicy).where(DocumentAccessPolicy.document_id == doc.id)
            )
            for role_id in verified_roles:
                session.add(
                    DocumentAccessPolicy(
                        organization_id=actor.org_id,
                        document_id=doc.id,
                        role_id=role_id,
                        can_read=True,
                    )
                )
        else:
            policies = await self._policies_map(session, [doc.id])
            verified_roles = policies.get(doc.id, [])

        await session.flush()
        # Reload server-updated columns (e.g. updated_at). Without this, reading
        # doc.updated_at in _to_response triggers a lazy load and raises MissingGreenlet.
        await session.refresh(doc)
        session.add(
            AuditLog(
                organization_id=actor.org_id,
                user_id=actor.user_id,
                action="document.updated",
                resource_type="document",
                resource_id=doc.id,
                status="success",
                ip_address=ip_address,
                details={
                    "title": doc.title,
                    "department": doc.department,
                    "confidentiality_level": doc.confidentiality_level,
                    "allowed_role_count": len(verified_roles),
                },
            )
        )
        return self._to_response(doc, verified_roles)

    async def delete_document(
        self,
        session: AsyncSession,
        actor: AuthenticatedUser,
        document_id: uuid.UUID,
        *,
        ip_address: str | None = None,
    ) -> None:
        doc = await session.scalar(select(Document).where(Document.id == document_id))
        if doc is None:
            raise NotFoundError("Document not found or you are not authorized to delete it.")

        stored_path = doc.storage_path
        title = doc.title
        await session.delete(doc)
        await session.flush()

        # Remove confined file on disk after DB delete succeeds
        self._storage.delete_document(stored_path)

        session.add(
            AuditLog(
                organization_id=actor.org_id,
                user_id=actor.user_id,
                action="document.deleted",
                resource_type="document",
                resource_id=document_id,
                status="success",
                ip_address=ip_address,
                details={"title": title},
            )
        )

    async def enqueue_reindex(
        self,
        session: AsyncSession,
        actor: AuthenticatedUser,
        document_id: uuid.UUID,
        *,
        ip_address: str | None = None,
    ) -> DocumentStatusResponse:
        """Reset document status to pending and push a fresh indexing job onto Redis."""
        doc = await session.scalar(select(Document).where(Document.id == document_id))
        if doc is None:
            raise NotFoundError("Document not found or you are not authorized to re-index it.")

        doc.status = "pending"
        doc.error_message = None
        await session.flush()
        # Reload server-updated columns (e.g. updated_at) to avoid MissingGreenlet below.
        await session.refresh(doc)

        session.add(
            AuditLog(
                organization_id=actor.org_id,
                user_id=actor.user_id,
                action="document.reindex_requested",
                resource_type="document",
                resource_id=doc.id,
                status="success",
                ip_address=ip_address,
                details={"title": doc.title},
            )
        )

        if self._redis is not None:
            job_payload = json.dumps(
                {
                    "document_id": str(doc.id),
                    "organization_id": str(actor.org_id),
                    "uploaded_by": str(actor.user_id),
                }
            )
            await self._redis.rpush(INGESTION_QUEUE_KEY, job_payload)

        return DocumentStatusResponse(
            document_id=doc.id,
            status=doc.status,  # type: ignore[arg-type]
            chunk_count=doc.chunk_count,
            injection_risk_flagged=doc.injection_risk_flagged,
            error_message=doc.error_message,
            updated_at=doc.updated_at,
        )