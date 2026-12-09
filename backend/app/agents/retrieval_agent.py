"""Agent 2: Secure Retrieval Agent — Database-Layer RLS + pgvector Search.

CRITICAL SECURITY BOUNDARY:
Authorization is enforced strictly inside PostgreSQL BEFORE any vector row leaves
the database (both via PostgreSQL FORCE ROW LEVEL SECURITY on rag_app_user and via
explicit tenant + document_access_policies SQL predicates). Unauthorized chunks
never enter Python memory or the LLM prompt context.
"""

from __future__ import annotations

import time
import uuid
from typing import Sequence

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.agents.retrieval_scoring import (
    RetrievalResult,
    format_pgvector_literal,
    rerank_authorized_candidates,
)
from app.core.config import Settings
from app.db.rls import TenantRLSContext, apply_rls_context
from app.models.entities import RetrievalLog
from app.services.embedding_service import EmbeddingProviderProtocol

SECURE_RETRIEVAL_SQL = """
SELECT
    dc.id AS chunk_id,
    dc.document_id,
    d.title AS document_title,
    d.original_filename,
    dc.chunk_index,
    dc.page_number,
    dc.department,
    dc.confidentiality_level,
    dc.content,
    dc.metadata,
    (1.0 - (dc.embedding <=> CAST(:query_embedding AS vector))) AS similarity
FROM document_chunks dc
JOIN documents d
  ON d.id = dc.document_id
 AND d.organization_id = dc.organization_id
WHERE d.status = 'ready'
  AND dc.organization_id = app_current_org_id()
  AND (
      app_is_org_admin()
      OR EXISTS (
          SELECT 1
          FROM document_access_policies dap
          WHERE dap.document_id = dc.document_id
            AND dap.organization_id = app_current_org_id()
            AND dap.can_read = TRUE
            AND dap.role_id = ANY(app_current_role_ids())
      )
  )
  AND (
      CAST(:department_filter AS TEXT[]) IS NULL
      OR dc.department = ANY(CAST(:department_filter AS TEXT[]))
  )
ORDER BY dc.embedding <=> CAST(:query_embedding AS vector) ASC
LIMIT :candidate_limit
"""


class SecureRetrievalAgent:
    """Trusted backend retrieval component (Agent 2) — never controlled by LLM output."""

    def __init__(self, settings: Settings, embedder: EmbeddingProviderProtocol) -> None:
        self._settings = settings
        self._embedder = embedder

    async def retrieve(
        self,
        *,
        session: AsyncSession,
        rls_ctx: TenantRLSContext,
        query: str,
        keywords: Sequence[str] = (),
        preferred_departments: Sequence[str] = (),
        strict_department_filter: Sequence[str] | None = None,
        top_k: int | None = None,
        min_similarity: float | None = None,
        detected_intent: str = "knowledge_lookup",
        message_id: uuid.UUID | None = None,
        record_log: bool = True,
    ) -> RetrievalResult:
        """Embed query and retrieve ONLY tenant- & role-authorized chunks from pgvector."""
        start_ts = time.perf_counter()
        effective_top_k = top_k or self._settings.top_k_retrieval
        effective_min_sim = (
            self._settings.min_retrieval_similarity if min_similarity is None else min_similarity
        )
        candidate_limit = min(40, max(effective_top_k * 3, 12))

        # 1. Re-assert verified transaction-local RLS context inside PostgreSQL
        await apply_rls_context(session, rls_ctx)

        # 2. Convert query into L2-normalized embedding and serialize safely for pgvector
        query_vector = self._embedder.embed_query(query)
        vector_literal = format_pgvector_literal(query_vector, self._embedder.dimension)

        dept_param = list(strict_department_filter) if strict_department_filter else None

        # 3. Execute database-layer authorized pgvector similarity search
        rows = (
            await session.execute(
                text(SECURE_RETRIEVAL_SQL),
                {
                    "query_embedding": vector_literal,
                    "department_filter": dept_param,
                    "candidate_limit": candidate_limit,
                },
            )
        ).mappings().all()

        # 4. Hybrid re-rank ONLY among authorized rows returned by PostgreSQL
        ranked_chunks = rerank_authorized_candidates(
            [dict(r) for r in rows],
            query=query,
            keywords=keywords,
            preferred_departments=preferred_departments,
            min_similarity=effective_min_sim,
            top_k=effective_top_k,
        )

        elapsed_ms = int((time.perf_counter() - start_ts) * 1000)
        doc_ids = tuple(dict.fromkeys(c.document_id for c in ranked_chunks))
        chunk_ids = tuple(c.chunk_id for c in ranked_chunks)
        top_sim = ranked_chunks[0].vector_similarity if ranked_chunks else None
        decision = "allowed" if ranked_chunks else "no_authorized_evidence"

        # 5. Record retrieval telemetry in retrieval_logs
        if record_log:
            session.add(
                RetrievalLog(
                    organization_id=rls_ctx.org_id,
                    user_id=rls_ctx.user_id,
                    message_id=message_id,
                    query_text=query[:2000],
                    detected_intent=detected_intent,
                    detected_departments=list(preferred_departments),
                    retrieved_document_ids=list(doc_ids),
                    retrieved_chunk_ids=list(chunk_ids),
                    retrieved_count=len(ranked_chunks),
                    top_similarity_score=top_sim,
                    permission_decision=decision,
                    retrieval_latency_ms=elapsed_ms,
                )
            )

        return RetrievalResult(
            query=query,
            chunks=ranked_chunks,
            permission_decision=decision,
            top_similarity_score=top_sim,
            retrieval_latency_ms=elapsed_ms,
            retrieved_document_ids=doc_ids,
            retrieved_chunk_ids=chunk_ids,
        )
