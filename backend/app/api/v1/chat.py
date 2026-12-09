"""Verified 5-Agent AI Knowledge Assistant & Conversation History API endpoints (/api/v1/chat/*)."""

from __future__ import annotations

import uuid
from typing import Literal

from fastapi import APIRouter, Depends, Query, Request, Response, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.dependencies import (
    AuthenticatedUser,
    get_tenant_db_session,
    require_permissions,
)
from app.core.config import Settings, get_settings
from app.core.exceptions import RateLimitError
from app.core.rate_limit import InMemorySlidingWindowLimiter, RedisSlidingWindowLimiter
from app.core.redis_client import get_redis
from app.schemas.chat import (
    ChatQueryRequest,
    ChatQueryResponse,
    ConversationDetailResponse,
    ConversationListResponse,
    ConversationMessageResponse,
    ConversationSummaryResponse,
    VerificationSummaryResponse,
)
from app.schemas.generation import CitationResponse
from app.schemas.verification import ClaimVerificationResponse
from app.services.chat_service import ChatService

router = APIRouter(prefix="/chat", tags=["AI Knowledge Assistant"])
_fallback_chat_limiter = InMemorySlidingWindowLimiter()


async def _enforce_chat_rate_limit(user: AuthenticatedUser, settings: Settings) -> None:
    key = f"chat:{user.org_id}:{user.user_id}"
    try:
        redis_client = get_redis()
    except RuntimeError:
        redis_client = None

    if redis_client is not None:
        limiter = RedisSlidingWindowLimiter(redis_client)
        decision = await limiter.check(
            key, limit=settings.rate_limit_query_per_minute, window_seconds=60
        )
    else:
        decision = _fallback_chat_limiter.check(
            key, limit=settings.rate_limit_query_per_minute, window_seconds=60
        )

    if not decision.allowed:
        raise RateLimitError(
            "Query rate limit exceeded. Please wait before asking another question.",
            retry_after=decision.retry_after_seconds,
        )


@router.post("/query", response_model=ChatQueryResponse)
async def ask_knowledge_assistant(
    payload: ChatQueryRequest,
    request: Request,
    current_user: AuthenticatedUser = Depends(require_permissions("chat:query")),
    session: AsyncSession = Depends(get_tenant_db_session),
    settings: Settings = Depends(get_settings),
) -> ChatQueryResponse:
    """Execute the full 5-agent verified workflow (Agents 1 -> 2 -> 3 -> 4 -> 5) and persist history."""
    await _enforce_chat_rate_limit(current_user, settings)

    service = ChatService(settings)
    client_ip = request.client.host if request.client else None
    user_agent = request.headers.get("user-agent")

    conv, assistant_msg, result = await service.ask(
        session=session,
        user=current_user,
        query=payload.query,
        conversation_id=payload.conversation_id,
        top_k=payload.top_k,
        ip_address=client_ip,
        user_agent=user_agent,
    )

    verification_summary: VerificationSummaryResponse | None = None
    if result.verification is not None:
        v = result.verification
        verification_summary = VerificationSummaryResponse(
            verdict=v.verdict,
            faithfulness_score=v.faithfulness_score,
            total_claims=v.total_claims,
            supported_claims=v.supported_claims,
            contradicted_claims=v.contradicted_claims,
            neutral_claims=v.neutral_claims,
            regeneration_attempts=result.regeneration_attempts,
            verification_latency_ms=v.verification_latency_ms,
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
                for c in v.claims
            ],
        )

    return ChatQueryResponse(
        conversation_id=conv.id,
        message_id=assistant_msg.id,
        query=payload.query,
        answer=result.final_answer,
        response_status=result.response_status,
        detected_intent=result.understanding.intent.value,
        relevant_departments=list(result.understanding.relevant_departments),
        permission_decision=result.permission_decision,
        total_latency_ms=result.total_latency_ms,
        retrieval_latency_ms=result.retrieval.retrieval_latency_ms if result.retrieval else 0,
        generation_latency_ms=result.generated.generation_latency_ms if result.generated else 0,
        execution_trace=list(result.execution_trace),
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
            for c in result.citations
        ],
        verification=verification_summary,
    )


@router.get("/conversations", response_model=ConversationListResponse)
async def list_user_conversations(
    limit: int = Query(default=50, ge=1, le=200),
    scope: Literal["mine", "organization"] = Query(default="mine"),
    user_id: uuid.UUID | None = Query(default=None),
    current_user: AuthenticatedUser = Depends(require_permissions("chat:query")),
    session: AsyncSession = Depends(get_tenant_db_session),
    settings: Settings = Depends(get_settings),
) -> ConversationListResponse:
    """List conversations within the tenant (Organization Admins may pass scope=organization)."""
    service = ChatService(settings)
    items = await service.list_conversations(
        session=session,
        user=current_user,
        limit=limit,
        scope=scope,
        owner_user_id=user_id,
    )
    summaries = [
        ConversationSummaryResponse(
            id=conv.id,
            user_id=conv.user_id,
            user_full_name=owner.full_name if owner else None,
            user_email=owner.email if owner else None,
            user_department=owner.department if owner else None,
            title=conv.title,
            created_at=conv.created_at,
            updated_at=conv.updated_at,
            message_count=msg_count,
        )
        for conv, owner, msg_count in items
    ]
    return ConversationListResponse(conversations=summaries, total=len(summaries))


@router.get("/conversations/{conversation_id}", response_model=ConversationDetailResponse)
async def get_conversation(
    conversation_id: uuid.UUID,
    request: Request,
    current_user: AuthenticatedUser = Depends(require_permissions("chat:query")),
    session: AsyncSession = Depends(get_tenant_db_session),
    settings: Settings = Depends(get_settings),
) -> ConversationDetailResponse:
    """Retrieve a single conversation's messages, citations, and DeBERTa-v3 verification summaries."""
    service = ChatService(settings)
    client_ip = request.client.host if request.client else None
    user_agent = request.headers.get("user-agent")
    conv, owner, rows = await service.get_conversation_detail(
        session=session,
        user=current_user,
        conversation_id=conversation_id,
        ip_address=client_ip,
        user_agent=user_agent,
    )

    msg_responses: list[ConversationMessageResponse] = []
    for msg, ver in rows:
        ver_summary: VerificationSummaryResponse | None = None
        if ver is not None:
            ver_summary = VerificationSummaryResponse(
                verdict=ver.verdict,
                faithfulness_score=ver.faithfulness_score,
                total_claims=ver.total_claims,
                supported_claims=ver.supported_claims,
                contradicted_claims=ver.contradicted_claims,
                neutral_claims=ver.neutral_claims,
                regeneration_attempts=ver.regeneration_attempts,
                verification_latency_ms=ver.verification_latency_ms,
                claims=[
                    ClaimVerificationResponse(
                        claim_text=str(c.get("claim_text", "")),
                        verdict=str(c.get("verdict", "not_supported")),
                        entailment_score=float(c.get("entailment_score", 0.0)),
                        contradiction_score=float(c.get("contradiction_score", 0.0)),
                        neutral_score=float(c.get("neutral_score", 0.0)),
                        best_source_tag=c.get("best_source_tag"),
                        best_document_title=c.get("best_document_title"),
                        evidence_excerpt=c.get("evidence_excerpt"),
                    )
                    for c in (ver.claims or [])
                ],
            )
        msg_responses.append(
            ConversationMessageResponse(
                id=msg.id,
                sender=msg.sender,
                content=msg.content,
                response_status=msg.response_status,
                latency_ms=msg.latency_ms,
                citations=list(msg.citations or []),
                created_at=msg.created_at,
                verification=ver_summary,
            )
        )

    return ConversationDetailResponse(
        id=conv.id,
        user_id=conv.user_id,
        user_full_name=owner.full_name if owner else None,
        user_email=owner.email if owner else None,
        user_department=owner.department if owner else None,
        title=conv.title,
        created_at=conv.created_at,
        updated_at=conv.updated_at,
        messages=msg_responses,
    )


@router.delete(
    "/conversations/{conversation_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    response_class=Response,
)
async def delete_conversation(
    conversation_id: uuid.UUID,
    current_user: AuthenticatedUser = Depends(require_permissions("chat:query")),
    session: AsyncSession = Depends(get_tenant_db_session),
    settings: Settings = Depends(get_settings),
) -> Response:
    """Delete a conversation owned by the authenticated user."""
    service = ChatService(settings)
    await service.delete_conversation(
        session=session, user=current_user, conversation_id=conversation_id
    )
    return Response(status_code=status.HTTP_204_NO_CONTENT)
