"""Trusted backend ChatService integrating the 5-agent LangGraph orchestrator with tenant RLS persistence."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.agents.answer_generation import AnswerGenerationAgent, AnswerGenerationError
from app.agents.orchestrator import MultiAgentOrchestrator, OrchestratorResult
from app.agents.query_understanding import QueryUnderstandingAgent, QueryUnderstandingResult
from app.agents.retrieval_agent import SecureRetrievalAgent
from app.agents.retrieval_scoring import RetrievalResult
from app.agents.verification_agent import HallucinationVerificationAgent, VerificationPolicy
from app.api.dependencies import AuthenticatedUser
from app.core.config import Settings
from app.core.exceptions import AuthorizationError, ExternalServiceError, NotFoundError
from app.models.entities import (
    AuditLog,
    Conversation,
    Message,
    Organization,
    RetrievalLog,
    SecurityEvent,
    User,
    VerificationResult,
)
from app.services.embedding_service import get_embedding_service
from app.services.llm_client import LLMMessage, get_llm_client
from app.services.monitoring_service import MonitoringService
from app.services.nli_service import get_nli_model


def _derive_conversation_title(query: str) -> str:
    cleaned = " ".join(query.strip().split())
    if not cleaned:
        return "New Conversation"
    return cleaned[:97].rstrip() + "..." if len(cleaned) > 100 else cleaned


class ChatService:
    """Executes verified multi-agent chat queries and persists conversations, logs, and NLI results under RLS."""

    def __init__(self, settings: Settings) -> None:
        self._settings = settings

    async def _load_or_create_conversation(
        self,
        *,
        session: AsyncSession,
        user: AuthenticatedUser,
        conversation_id: uuid.UUID | None,
        query: str,
    ) -> Conversation:
        if conversation_id is not None:
            conv = (
                await session.execute(
                    select(Conversation).where(
                        Conversation.id == conversation_id,
                        Conversation.organization_id == user.org_id,
                        Conversation.user_id == user.user_id,
                    )
                )
            ).scalar_one_or_none()
            if conv is None:
                raise NotFoundError("Conversation not found.")
            return conv

        conv = Conversation(
            organization_id=user.org_id,
            user_id=user.user_id,
            title=_derive_conversation_title(query),
        )
        session.add(conv)
        await session.flush()
        return conv

    async def _load_recent_history(
        self,
        *,
        session: AsyncSession,
        user: AuthenticatedUser,
        conversation_id: uuid.UUID,
    ) -> tuple[LLMMessage, ...]:
        rows = (
            await session.execute(
                select(Message)
                .where(
                    Message.conversation_id == conversation_id,
                    Message.organization_id == user.org_id,
                )
                .order_by(Message.created_at.desc())
                .limit(6)
            )
        ).scalars().all()
        ordered = list(reversed(rows))
        return tuple(
            LLMMessage(role="user" if m.sender == "user" else "assistant", content=m.content)
            for m in ordered
        )

    async def _load_verification_policy(
        self,
        *,
        session: AsyncSession,
        user: AuthenticatedUser,
    ) -> VerificationPolicy:
        org = (
            await session.execute(select(Organization).where(Organization.id == user.org_id))
        ).scalar_one_or_none()
        return VerificationPolicy.from_org_settings(
            org.settings if org else None,
            default_min_faithfulness=self._settings.min_faithfulness_score,
            default_min_entailment=self._settings.min_entailment_probability,
            default_max_contradiction=self._settings.max_contradiction_probability,
            default_max_regenerations=self._settings.max_regeneration_attempts,
        )

    async def ask(
        self,
        *,
        session: AsyncSession,
        user: AuthenticatedUser,
        query: str,
        conversation_id: uuid.UUID | None = None,
        top_k: int | None = None,
        ip_address: str | None = None,
        user_agent: str | None = None,
    ) -> tuple[Conversation, Message, OrchestratorResult]:
        """Run the full 5-agent verified pipeline and persist all audit/verification records."""
        conv = await self._load_or_create_conversation(
            session=session,
            user=user,
            conversation_id=conversation_id,
            query=query,
        )
        history = await self._load_recent_history(
            session=session,
            user=user,
            conversation_id=conv.id,
        )
        policy = await self._load_verification_policy(session=session, user=user)

        # 1. Persist user message
        user_msg = Message(
            organization_id=user.org_id,
            conversation_id=conv.id,
            sender="user",
            content=query.strip(),
            citations=[],
            response_status="user_query",
            latency_ms=0,
        )
        session.add(user_msg)
        await session.flush()

        # 2. Construct trusted backend agents (Agent 2 bound strictly to verified RLS context)
        llm_client = get_llm_client(self._settings)
        embedder = get_embedding_service(self._settings)
        nli_model = get_nli_model(self._settings)

        query_agent = QueryUnderstandingAgent(llm_client=llm_client, use_llm=True)
        retrieval_agent = SecureRetrievalAgent(settings=self._settings, embedder=embedder)
        answer_agent = AnswerGenerationAgent(
            llm_client=llm_client,
            temperature=self._settings.llm_temperature,
        )
        verification_agent = HallucinationVerificationAgent(nli_provider=nli_model, policy=policy)
        rls_ctx = user.to_rls_context()

        async def _secure_retrieve(understanding: QueryUnderstandingResult) -> RetrievalResult:
            return await retrieval_agent.retrieve(
                session=session,
                rls_ctx=rls_ctx,
                query=understanding.normalized_query,
                keywords=understanding.keywords,
                preferred_departments=understanding.relevant_departments,
                detected_intent=understanding.intent.value,
                top_k=top_k,
                record_log=False,  # Persisted below once assistant message_id is assigned
            )

        orchestrator = MultiAgentOrchestrator(
            query_agent=query_agent,
            answer_agent=answer_agent,
            verification_agent=verification_agent,
            retrieve_fn=_secure_retrieve,
            use_langgraph=True,
        )

        try:
            result = await orchestrator.run(
                query=query,
                policy=policy,
                conversation_history=history,
            )
        except AnswerGenerationError as exc:
            raise ExternalServiceError(
                "Local LLM service is temporarily unavailable. Please ensure Ollama is running."
            ) from exc

        # 3. Persist verified assistant message
        assistant_msg = Message(
            organization_id=user.org_id,
            conversation_id=conv.id,
            sender="assistant",
            content=result.final_answer,
            citations=[c.to_dict() for c in result.citations],
            response_status=result.response_status,
            latency_ms=result.total_latency_ms,
        )
        session.add(assistant_msg)
        conv.updated_at = datetime.now(timezone.utc)
        await session.flush()

        # 4. Persist RetrievalLog linked to assistant message
        session.add(
            RetrievalLog(
                organization_id=user.org_id,
                user_id=user.user_id,
                message_id=assistant_msg.id,
                query_text=query[:2000],
                detected_intent=result.understanding.intent.value,
                detected_departments=list(result.understanding.relevant_departments),
                retrieved_document_ids=list(result.retrieval.retrieved_document_ids)
                if result.retrieval
                else [],
                retrieved_chunk_ids=list(result.retrieval.retrieved_chunk_ids)
                if result.retrieval
                else [],
                retrieved_count=len(result.retrieval.chunks) if result.retrieval else 0,
                top_similarity_score=result.retrieval.top_similarity_score
                if result.retrieval
                else None,
                permission_decision=result.permission_decision,
                retrieval_latency_ms=result.retrieval.retrieval_latency_ms
                if result.retrieval
                else 0,
            )
        )

        # 5. Persist VerificationResult linked to assistant message
        if result.verification is not None:
            ver = result.verification
            db_verdict = (
                ver.verdict
                if ver.verdict in {"passed", "regenerated_passed", "rejected", "fallback", "skipped"}
                else "rejected"
            )
            session.add(
                VerificationResult(
                    organization_id=user.org_id,
                    message_id=assistant_msg.id,
                    claims=[c.to_dict() for c in ver.claims],
                    total_claims=ver.total_claims,
                    supported_claims=ver.supported_claims,
                    contradicted_claims=ver.contradicted_claims,
                    neutral_claims=ver.neutral_claims,
                    faithfulness_score=ver.faithfulness_score,
                    verdict=db_verdict,
                    regeneration_attempts=result.regeneration_attempts,
                    verification_latency_ms=ver.verification_latency_ms,
                )
            )
        else:
            session.add(
                VerificationResult(
                    organization_id=user.org_id,
                    message_id=assistant_msg.id,
                    claims=[],
                    total_claims=0,
                    supported_claims=0,
                    contradicted_claims=0,
                    neutral_claims=0,
                    faithfulness_score=1.0 if result.response_status == "direct" else 0.0,
                    verdict="skipped" if result.response_status == "direct" else "fallback",
                    regeneration_attempts=0,
                    verification_latency_ms=0,
                )
            )

        # 6. Persist append-only AuditLog & any SecurityEvents emitted by Agent 5
        session.add(
            AuditLog(
                organization_id=user.org_id,
                user_id=user.user_id,
                action="chat.query",
                resource_type="conversation",
                resource_id=conv.id,
                status=result.audit_status,
                ip_address=ip_address,
                user_agent=user_agent,
                details={
                    "message_id": str(assistant_msg.id),
                    "intent": result.understanding.intent.value,
                    "permission_decision": result.permission_decision,
                    "response_status": result.response_status,
                    "retrieved_count": len(result.retrieval.chunks) if result.retrieval else 0,
                    "faithfulness_score": result.verification.faithfulness_score
                    if result.verification
                    else None,
                    "regeneration_attempts": result.regeneration_attempts,
                    "total_latency_ms": result.total_latency_ms,
                    "execution_trace": list(result.execution_trace),
                },
            )
        )

        for evt in result.security_events:
            session.add(
                SecurityEvent(
                    organization_id=user.org_id,
                    user_id=user.user_id,
                    event_type=evt["event_type"],
                    severity=evt["severity"],
                    description=evt["description"],
                    ip_address=ip_address,
                    event_metadata=evt.get("metadata", {}),
                )
            )

        await session.flush()

        # 7. Agent 5 rolling-window behavioral anomaly detection (burst denials, injection campaigns, recon)
        monitor = MonitoringService()
        await monitor.run_post_query_security_check(
            session=session,
            org_id=user.org_id,
            user_id=user.user_id,
            ip_address=ip_address,
        )
        await session.flush()
        return conv, assistant_msg, result

    async def list_conversations(
        self,
        *,
        session: AsyncSession,
        user: AuthenticatedUser,
        limit: int = 50,
        scope: str = "mine",
        owner_user_id: uuid.UUID | None = None,
    ) -> list[tuple[Conversation, User | None, int]]:
        """List conversations within tenant; Organization Admins may view all tenant users' threads."""
        if scope not in {"mine", "organization"}:
            scope = "mine"

        if not user.is_org_admin and (
            scope == "organization"
            or (owner_user_id is not None and owner_user_id != user.user_id)
        ):
            raise AuthorizationError(
                "Only organization administrators can view other users' conversations."
            )

        filters = [Conversation.organization_id == user.org_id]
        if scope == "organization" and user.is_org_admin:
            if owner_user_id is not None:
                filters.append(Conversation.user_id == owner_user_id)
        else:
            filters.append(Conversation.user_id == user.user_id)

        stmt = (
            select(Conversation, User, func.count(Message.id))
            .outerjoin(User, User.id == Conversation.user_id)
            .outerjoin(Message, Message.conversation_id == Conversation.id)
            .where(*filters)
            .group_by(Conversation.id, User.id)
            .order_by(Conversation.updated_at.desc())
            .limit(limit)
        )
        rows = (await session.execute(stmt)).all()
        return [(row[0], row[1], int(row[2])) for row in rows]

    async def get_conversation_detail(
        self,
        *,
        session: AsyncSession,
        user: AuthenticatedUser,
        conversation_id: uuid.UUID,
        ip_address: str | None = None,
        user_agent: str | None = None,
    ) -> tuple[Conversation, User | None, list[tuple[Message, VerificationResult | None]]]:
        """Fetch conversation messages & verification reports (owner or same-tenant Org Admin oversight)."""
        filters = [
            Conversation.id == conversation_id,
            Conversation.organization_id == user.org_id,
        ]
        if not user.is_org_admin:
            filters.append(Conversation.user_id == user.user_id)

        row = (
            await session.execute(
                select(Conversation, User)
                .outerjoin(User, User.id == Conversation.user_id)
                .where(*filters)
            )
        ).first()
        if row is None:
            raise NotFoundError("Conversation not found.")
        conv, owner = row[0], row[1]

        # Record governance audit entry when an Org Admin inspects another user's thread
        if user.is_org_admin and conv.user_id != user.user_id:
            session.add(
                AuditLog(
                    organization_id=user.org_id,
                    user_id=user.user_id,
                    action="chat.oversight_view",
                    resource_type="conversation",
                    resource_id=conv.id,
                    status="success",
                    ip_address=ip_address,
                    user_agent=user_agent,
                    details={
                        "target_user_id": str(conv.user_id),
                        "target_user_email": owner.email if owner else None,
                    },
                )
            )
            await session.flush()

        msgs = (
            await session.execute(
                select(Message)
                .where(
                    Message.conversation_id == conv.id,
                    Message.organization_id == user.org_id,
                )
                .order_by(Message.created_at.asc())
            )
        ).scalars().all()

        msg_ids = [m.id for m in msgs]
        ver_map: dict[uuid.UUID, VerificationResult] = {}
        if msg_ids:
            vers = (
                await session.execute(
                    select(VerificationResult).where(
                        VerificationResult.organization_id == user.org_id,
                        VerificationResult.message_id.in_(msg_ids),
                    )
                )
            ).scalars().all()
            ver_map = {v.message_id: v for v in vers}

        return conv, owner, [(m, ver_map.get(m.id)) for m in msgs]

    async def delete_conversation(
        self,
        *,
        session: AsyncSession,
        user: AuthenticatedUser,
        conversation_id: uuid.UUID,
    ) -> None:
        """Delete a conversation owned by the authenticated user within their tenant."""
        conv = (
            await session.execute(
                select(Conversation).where(
                    Conversation.id == conversation_id,
                    Conversation.organization_id == user.org_id,
                    Conversation.user_id == user.user_id,
                )
            )
        ).scalar_one_or_none()
        if conv is None:
            raise NotFoundError("Conversation not found.")
        await session.delete(conv)
