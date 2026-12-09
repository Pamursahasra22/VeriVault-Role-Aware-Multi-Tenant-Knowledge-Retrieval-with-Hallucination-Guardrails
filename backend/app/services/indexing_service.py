"""Atomic document indexing pipeline: storage -> extraction -> chunking -> embeddings -> pgvector."""

from __future__ import annotations

import logging
import time
import uuid
from dataclasses import dataclass
from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.core.config import Settings
from app.db.rls import TenantRLSContext, apply_rls_context
from app.models.entities import AuditLog, Document, DocumentChunk, SecurityEvent
from app.services.document_processor import prepare_document_for_indexing
from app.services.embedding_service import (
    EmbeddingProviderProtocol,
    validate_embedding_vector,
)
from app.services.storage_service import LocalTenantStorageService

logger = logging.getLogger("sentinelrag.indexing")


@dataclass(frozen=True)
class IndexingSummary:
    """Measured telemetry returned after indexing a single document."""

    document_id: uuid.UUID
    organization_id: uuid.UUID
    status: str
    chunk_count: int
    injection_risk_flagged: bool
    elapsed_ms: int
    error_message: str | None = None


def build_indexed_chunk_records(
    *,
    chunks: list[Any] | tuple[Any, ...],
    embeddings: list[list[float]],
    expected_dimension: int,
) -> list[dict[str, Any]]:
    """Pair PreparedChunk artifacts with strictly validated unit-normalized embedding vectors."""
    if len(chunks) != len(embeddings):
        raise ValueError(
            f"Chunk/embedding count mismatch: {len(chunks)} chunks vs {len(embeddings)} vectors."
        )
    records: list[dict[str, Any]] = []
    for chunk, vector in zip(chunks, embeddings):
        normalized_vec = validate_embedding_vector(vector, expected_dimension)
        records.append(
            {
                "organization_id": chunk.organization_id,
                "document_id": chunk.document_id,
                "chunk_index": chunk.chunk_index,
                "content": chunk.content,
                "token_count": chunk.token_count,
                "page_number": chunk.page_number,
                "department": chunk.department,
                "confidentiality_level": chunk.confidentiality_level,
                "chunk_metadata": dict(chunk.metadata),
                "embedding": normalized_vec,
            }
        )
    return records


class DocumentIndexingService:
    """Executes extraction, embedding generation, and atomic pgvector persistence under tenant RLS."""

    def __init__(
        self,
        *,
        settings: Settings,
        session_factory: async_sessionmaker[AsyncSession],
        storage: LocalTenantStorageService,
        embedder: EmbeddingProviderProtocol,
    ) -> None:
        self._settings = settings
        self._session_factory = session_factory
        self._storage = storage
        self._embedder = embedder

    @staticmethod
    def _worker_rls_context(org_id: uuid.UUID, actor_id: uuid.UUID | None) -> TenantRLSContext:
        # Runs strictly on rag_app_user (NOBYPASSRLS) scoped exclusively to org_id
        effective_user = actor_id or uuid.UUID(int=0)
        return TenantRLSContext(
            org_id=org_id,
            user_id=effective_user,
            role_ids=(uuid.UUID(int=0),),
            is_org_admin=True,
        )

    async def index_document(
        self,
        *,
        organization_id: uuid.UUID,
        document_id: uuid.UUID,
        uploaded_by: uuid.UUID | None = None,
    ) -> IndexingSummary:
        """Process a pending/updated document and commit its pgvector embeddings atomically."""
        start_time = time.perf_counter()
        rls_ctx = self._worker_rls_context(organization_id, uploaded_by)

        # Phase A: Mark status = 'processing' immediately for real-time UI polling
        async with self._session_factory() as session:
            async with session.begin():
                await apply_rls_context(session, rls_ctx)
                doc = await session.scalar(select(Document).where(Document.id == document_id))
                if doc is None:
                    return IndexingSummary(
                        document_id=document_id,
                        organization_id=organization_id,
                        status="not_found",
                        chunk_count=0,
                        injection_risk_flagged=False,
                        elapsed_ms=int((time.perf_counter() - start_time) * 1000),
                        error_message="Document no longer exists.",
                    )
                doc.status = "processing"
                doc.error_message = None
                stored_path = doc.storage_path
                filename = doc.original_filename
                title = doc.title
                department = doc.department
                confidentiality_level = doc.confidentiality_level
                owner_id = doc.uploaded_by or uploaded_by

        # Phase B: Extract text, scan for prompt injection, chunk, and compute embeddings outside DB tx
        try:
            raw_bytes = self._storage.read_document(stored_path)
            artifacts = prepare_document_for_indexing(
                organization_id=organization_id,
                document_id=document_id,
                filename_or_ext=filename,
                content=raw_bytes,
                title=title,
                department=department,
                confidentiality_level=confidentiality_level,
                chunk_size_tokens=self._settings.chunk_size_tokens,
                chunk_overlap_tokens=self._settings.chunk_overlap_tokens,
            )
            if not artifacts.chunks:
                raise ValueError("Document produced zero indexable text chunks.")

            texts = [chunk.content for chunk in artifacts.chunks]
            vectors = self._embedder.embed_documents(texts, batch_size=32)
            chunk_records = build_indexed_chunk_records(
                chunks=artifacts.chunks,
                embeddings=vectors,
                expected_dimension=self._embedder.dimension,
            )

            # Phase C: Atomically replace chunks, update document to 'ready', and log telemetry
            async with self._session_factory() as session:
                async with session.begin():
                    await apply_rls_context(session, rls_ctx)
                    doc = await session.scalar(select(Document).where(Document.id == document_id))
                    if doc is None:
                        return IndexingSummary(
                            document_id=document_id,
                            organization_id=organization_id,
                            status="deleted_during_indexing",
                            chunk_count=0,
                            injection_risk_flagged=False,
                            elapsed_ms=int((time.perf_counter() - start_time) * 1000),
                        )

                    await session.execute(
                        delete(DocumentChunk).where(DocumentChunk.document_id == document_id)
                    )
                    session.add_all(DocumentChunk(**record) for record in chunk_records)

                    doc.status = "ready"
                    doc.chunk_count = len(chunk_records)
                    doc.injection_risk_flagged = artifacts.injection_scan.flagged
                    doc.error_message = None

                    elapsed_ms = int((time.perf_counter() - start_time) * 1000)

                    if artifacts.injection_scan.flagged:
                        session.add(
                            SecurityEvent(
                                organization_id=organization_id,
                                user_id=owner_id,
                                event_type="prompt_injection_detected",
                                severity=artifacts.injection_scan.highest_severity,
                                description=(
                                    f"Potential indirect prompt injection detected in document '{title}'."
                                ),
                                event_metadata={
                                    "document_id": str(document_id),
                                    "matched_rules": [
                                        {
                                            "rule_id": m.rule_id,
                                            "severity": m.severity,
                                            "excerpt": m.excerpt[:180],
                                        }
                                        for m in artifacts.injection_scan.matches
                                    ],
                                    "invisible_chars_stripped": (
                                        artifacts.injection_scan.invisible_chars_stripped
                                    ),
                                },
                            )
                        )

                    session.add(
                        AuditLog(
                            organization_id=organization_id,
                            user_id=owner_id,
                            action="document.indexed",
                            resource_type="document",
                            resource_id=document_id,
                            status="success",
                            details={
                                "chunk_count": len(chunk_records),
                                "embedding_model": self._embedder.model_name,
                                "embedding_dim": self._embedder.dimension,
                                "injection_risk_flagged": artifacts.injection_scan.flagged,
                                "elapsed_ms": elapsed_ms,
                            },
                        )
                    )

            logger.info(
                "document_indexed document_id=%s org_id=%s chunks=%d elapsed_ms=%d",
                document_id,
                organization_id,
                len(chunk_records),
                elapsed_ms,
            )
            return IndexingSummary(
                document_id=document_id,
                organization_id=organization_id,
                status="ready",
                chunk_count=len(chunk_records),
                injection_risk_flagged=artifacts.injection_scan.flagged,
                elapsed_ms=elapsed_ms,
            )

        except Exception as exc:
            elapsed_ms = int((time.perf_counter() - start_time) * 1000)
            sanitized_error = str(exc).strip()[:500] or "Document indexing failed."
            logger.exception("document_index_failed document_id=%s", document_id)

            async with self._session_factory() as session:
                async with session.begin():
                    await apply_rls_context(session, rls_ctx)
                    doc = await session.scalar(select(Document).where(Document.id == document_id))
                    if doc is not None:
                        doc.status = "failed"
                        doc.error_message = sanitized_error
                        session.add(
                            AuditLog(
                                organization_id=organization_id,
                                user_id=doc.uploaded_by or uploaded_by,
                                action="document.index_failed",
                                resource_type="document",
                                resource_id=document_id,
                                status="failure",
                                details={"error": sanitized_error, "elapsed_ms": elapsed_ms},
                            )
                        )

            return IndexingSummary(
                document_id=document_id,
                organization_id=organization_id,
                status="failed",
                chunk_count=0,
                injection_risk_flagged=False,
                elapsed_ms=elapsed_ms,
                error_message=sanitized_error,
            )
