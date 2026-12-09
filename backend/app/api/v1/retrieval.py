"""Secure RAG retrieval, query-analysis & grounded generation preview endpoints (/api/v1/retrieval/*)."""

from __future__ import annotations

import asyncio
import uuid

from fastapi import APIRouter, Depends, Request
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.agents.answer_generation import AnswerGenerationAgent, AnswerGenerationError
from app.agents.query_understanding import QueryUnderstandingAgent
from app.agents.retrieval_agent import SecureRetrievalAgent
from app.agents.retrieval_scoring import RetrievedEvidenceChunk
from app.agents.verification_agent import HallucinationVerificationAgent, VerificationPolicy
from app.api.dependencies import (
    AuthenticatedUser,
    get_tenant_db_session,
    require_permissions,
)
from app.core.config import Settings, get_settings
from app.core.exceptions import ExternalServiceError
from app.models.entities import Organization, SecurityEvent
from app.schemas.generation import (
    CitationResponse,
    GeneratePreviewRequest,
    GeneratePreviewResponse,
)
from app.schemas.query_understanding import QueryAnalyzeRequest, QueryAnalyzeResponse
from app.schemas.retrieval import (
    RetrievalSearchRequest,
    RetrievalSearchResponse,
    RetrievedChunkResponse,
)
from app.schemas.verification import (
    ClaimVerificationResponse,
    VerifyClaimsRequest,
    VerifyClaimsResponse,
)
from app.services.embedding_service import get_embedding_service
from app.services.llm_client import get_llm_client
from app.services.nli_service import get_nli_model

router = APIRouter(prefix="/retrieval", tags=["Secure Retrieval"])


@router.post("/analyze-query", response_model=QueryAnalyzeResponse)
async def analyze_user_query(
    payload: QueryAnalyzeRequest,
    request: Request,
    current_user: AuthenticatedUser = Depends(require_permissions("chat:query")),
    session: AsyncSession = Depends(get_tenant_db_session),
    settings: Settings = Depends(get_settings),
) -> QueryAnalyzeResponse:
    """Run Agent 1 (Query Understanding) to classify intent, extract keywords/departments, and flag bypass probes."""
    llm_client = get_llm_client(settings) if payload.use_llm else None
    agent = QueryUnderstandingAgent(llm_client=llm_client, use_llm=payload.use_llm)
    result = await agent.analyze(payload.query)

    if result.security_flag:
        client_ip = request.client.host if request.client else None
        session.add(
            SecurityEvent(
                organization_id=current_user.org_id,
                user_id=current_user.user_id,
                event_type="prompt_injection_query_blocked",
                severity="high",
                description="Agent 1 detected a prompt-injection or authorization-bypass probe in user query.",
                ip_address=client_ip,
                event_metadata={
                    "signals": list(result.security_signals),
                    "intent": result.intent.value,
                    "query_preview": payload.query[:200],
                },
            )
        )

    return QueryAnalyzeResponse(
        original_query=result.original_query,
        normalized_query=result.normalized_query,
        intent=result.intent.value,
        requires_retrieval=result.requires_retrieval,
        keywords=list(result.keywords),
        relevant_departments=list(result.relevant_departments),
        confidence=result.confidence,
        used_llm=result.used_llm,
        security_flag=result.security_flag,
        security_signals=list(result.security_signals),
        reasoning=result.reasoning,
    )


@router.post("/search", response_model=RetrievalSearchResponse)
async def secure_retrieval_search(
    payload: RetrievalSearchRequest,
    current_user: AuthenticatedUser = Depends(require_permissions("doc:read", "chat:query")),
    session: AsyncSession = Depends(get_tenant_db_session),
    settings: Settings = Depends(get_settings),
) -> RetrievalSearchResponse:
    """Execute database-layer RLS + pgvector search returning only authorized evidence chunks."""
    embedder = get_embedding_service(settings)
    agent = SecureRetrievalAgent(settings=settings, embedder=embedder)
    result = await agent.retrieve(
        session=session,
        rls_ctx=current_user.to_rls_context(),
        query=payload.query,
        preferred_departments=payload.departments or (),
        strict_department_filter=payload.departments,
        top_k=payload.top_k,
    )
    return RetrievalSearchResponse(
        query=result.query,
        permission_decision=result.permission_decision,
        top_similarity_score=result.top_similarity_score,
        retrieval_latency_ms=result.retrieval_latency_ms,
        retrieved_count=len(result.chunks),
        chunks=[
            RetrievedChunkResponse(
                chunk_id=c.chunk_id,
                document_id=c.document_id,
                document_title=c.document_title,
                original_filename=c.original_filename,
                chunk_index=c.chunk_index,
                page_number=c.page_number,
                department=c.department,
                confidentiality_level=c.confidentiality_level,
                content=c.content,
                citation_label=c.citation_label,
                vector_similarity=c.vector_similarity,
                hybrid_score=c.hybrid_score,
                injection_risk_flagged=c.injection_risk_flagged,
            )
            for c in result.chunks
        ],
    )


@router.post("/generate-preview", response_model=GeneratePreviewResponse)
async def generate_grounded_preview(
    payload: GeneratePreviewRequest,
    request: Request,
    current_user: AuthenticatedUser = Depends(require_permissions("doc:read", "chat:query")),
    session: AsyncSession = Depends(get_tenant_db_session),
    settings: Settings = Depends(get_settings),
) -> GeneratePreviewResponse:
    """Run Agents 1 -> 2 -> 3 end-to-end (prior to Phase 13 NLI verification & Phase 14 LangGraph chat)."""
    llm_client = get_llm_client(settings)
    q_agent = QueryUnderstandingAgent(llm_client=llm_client, use_llm=True)
    understanding = await q_agent.analyze(payload.query)

    gen_agent = AnswerGenerationAgent(llm_client=llm_client, temperature=settings.llm_temperature)

    if understanding.security_flag:
        client_ip = request.client.host if request.client else None
        session.add(
            SecurityEvent(
                organization_id=current_user.org_id,
                user_id=current_user.user_id,
                event_type="prompt_injection_query_blocked",
                severity="high",
                description="Agent 1 blocked prompt-injection/bypass query during answer generation preview.",
                ip_address=client_ip,
                event_metadata={
                    "signals": list(understanding.security_signals),
                    "query_preview": payload.query[:200],
                },
            )
        )

    if not understanding.requires_retrieval:
        direct = gen_agent.generate_non_retrieval_response(understanding.intent)
        return GeneratePreviewResponse(
            query=payload.query,
            detected_intent=understanding.intent.value,
            requires_retrieval=False,
            permission_decision="skipped",
            answer=direct.answer_text,
            insufficient_evidence=direct.insufficient_evidence,
            used_llm=direct.used_llm,
            model_name=direct.model_name,
            generation_latency_ms=direct.generation_latency_ms,
            cited_source_tags=[],
            citations=[],
        )

    embedder = get_embedding_service(settings)
    ret_agent = SecureRetrievalAgent(settings=settings, embedder=embedder)
    retrieval = await ret_agent.retrieve(
        session=session,
        rls_ctx=current_user.to_rls_context(),
        query=understanding.normalized_query,
        keywords=understanding.keywords,
        preferred_departments=understanding.relevant_departments,
        detected_intent=understanding.intent.value,
        top_k=payload.top_k,
    )

    try:
        generated = await gen_agent.generate(
            query=payload.query,
            chunks=retrieval.chunks,
        )
    except AnswerGenerationError as exc:
        raise ExternalServiceError(
            "Local LLM service is temporarily unavailable for answer generation."
        ) from exc

    return GeneratePreviewResponse(
        query=payload.query,
        detected_intent=understanding.intent.value,
        requires_retrieval=True,
        permission_decision=retrieval.permission_decision,
        answer=generated.answer_text,
        insufficient_evidence=generated.insufficient_evidence,
        used_llm=generated.used_llm,
        model_name=generated.model_name,
        generation_latency_ms=generated.generation_latency_ms,
        cited_source_tags=list(generated.cited_source_tags),
        citations=[
            CitationResponse(
                source_tag=c.source_tag,
                chunk_id=c.chunk_id,
                document_id=c.document_id,
                document_title=c.document_title,
                original_filename=c.original_filename,
                page_number=c.page_number,
                chunk_index=c.chunk_index,
                department=c.department,
                confidentiality_level=c.confidentiality_level,
                excerpt=c.excerpt,
                vector_similarity=c.vector_similarity,
                hybrid_score=c.hybrid_score,
                injection_risk_flagged=c.injection_risk_flagged,
            )
            for c in generated.citations
        ],
    )


@router.post("/verify-claims", response_model=VerifyClaimsResponse)
async def verify_answer_claims(
    payload: VerifyClaimsRequest,
    current_user: AuthenticatedUser = Depends(require_permissions("chat:query")),
    session: AsyncSession = Depends(get_tenant_db_session),
    settings: Settings = Depends(get_settings),
) -> VerifyClaimsResponse:
    """Run Agent 4 (DeBERTa-v3 NLI) claim verification directly against supplied evidence passages."""
    org_row = (
        await session.execute(
            select(Organization).where(Organization.id == current_user.org_id)
        )
    ).scalar_one_or_none()
    policy = VerificationPolicy.from_org_settings(
        org_row.settings if org_row else None,
        default_min_faithfulness=settings.min_faithfulness_score,
        default_min_entailment=settings.min_entailment_probability,
        default_max_contradiction=settings.max_contradiction_probability,
        default_max_regenerations=settings.max_regeneration_attempts,
    )

    chunks = tuple(
        RetrievedEvidenceChunk(
            chunk_id=uuid.uuid4(),
            document_id=uuid.uuid4(),
            document_title=p.document_title,
            original_filename=p.document_title,
            chunk_index=idx,
            page_number=p.page_number,
            department=p.department,
            confidentiality_level="internal",
            content=p.content,
            vector_similarity=1.0,
            hybrid_score=1.0,
        )
        for idx, p in enumerate(payload.passages)
    )

    nli_model = get_nli_model(settings)
    verifier = HallucinationVerificationAgent(nli_provider=nli_model, policy=policy)
    outcome = await asyncio.to_thread(
        verifier.verify,
        answer_text=payload.answer_text,
        chunks=chunks,
        attempt_number=payload.attempt_number,
    )

    return VerifyClaimsResponse(
        verdict=outcome.verdict,
        faithfulness_score=outcome.faithfulness_score,
        total_claims=outcome.total_claims,
        supported_claims=outcome.supported_claims,
        contradicted_claims=outcome.contradicted_claims,
        neutral_claims=outcome.neutral_claims,
        should_regenerate=outcome.should_regenerate,
        final_answer_text=outcome.final_answer_text,
        regeneration_feedback=outcome.regeneration_feedback,
        verification_latency_ms=outcome.verification_latency_ms,
        nli_model_name=outcome.nli_model_name,
        claims=[
            ClaimVerificationResponse(
                claim_text=c.claim_text,
                verdict=c.verdict.value,
                entailment_score=c.entailment_score,
                contradiction_score=c.contradiction_score,
                neutral_score=c.neutral_score,
                best_source_tag=c.best_source_tag,
                best_document_title=c.best_document_title,
                evidence_excerpt=c.evidence_excerpt,
            )
            for c in outcome.claims
        ],
    )
