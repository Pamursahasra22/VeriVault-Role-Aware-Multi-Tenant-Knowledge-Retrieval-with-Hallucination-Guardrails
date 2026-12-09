"""Phase 14: Five-Agent Multi-Agent Orchestrator using LangGraph.

Coordinates:
  Agent 1: Query Understanding Agent (intent, keywords, soft dept hints, bypass detection)
  Agent 2: Secure Retrieval Agent (trusted backend + PostgreSQL RLS + pgvector)
  Agent 3: Grounded Answer Generation Agent (sandboxed prompt + validated inline citations)
  Agent 4: Hallucination Verification Agent (DeBERTa-v3 NLI claim verification + retry critique)
  Agent 5: Audit & Security Finalization Component (telemetry, verdicts, security events)

SECURITY INVARIANT:
Authorization is NEVER delegated to LangGraph state or LLM outputs. Agent 2 receives
trusted backend RLS context directly via dependency-injected retrieval callback.
"""

from __future__ import annotations

import asyncio
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Sequence, TypedDict

from app.agents.answer_generation import (
    INSUFFICIENT_EVIDENCE_MESSAGE,
    AnswerGenerationAgent,
    CitationRef,
    GeneratedAnswer,
)
from app.agents.query_understanding import (
    QueryIntent,
    QueryUnderstandingAgent,
    QueryUnderstandingResult,
)
from app.agents.retrieval_scoring import RetrievalResult, RetrievedEvidenceChunk
from app.agents.verification_agent import (
    HallucinationVerificationAgent,
    VerificationOutcome,
    VerificationPolicy,
)
from app.services.llm_client import LLMMessage

RetrieveCallable = Callable[[QueryUnderstandingResult], Awaitable[RetrievalResult]]


class AgentPipelineState(TypedDict, total=False):
    """Typed LangGraph state flowing deterministically across the 5-agent workflow."""

    query: str
    conversation_history: tuple[LLMMessage, ...]
    policy: VerificationPolicy

    # Agent 1 output
    understanding: QueryUnderstandingResult

    # Agent 2 output
    retrieval: RetrievalResult
    chunks: tuple[RetrievedEvidenceChunk, ...]

    # Agent 3 output & retry tracking
    attempt_number: int
    generated: GeneratedAnswer
    verification_feedback: str | None
    unsupported_claims: tuple[str, ...]

    # Agent 4 output
    verification: VerificationOutcome

    # Agent 5 finalized outputs
    final_answer: str
    final_citations: tuple[CitationRef, ...]
    response_status: str  # verified | regenerated_verified | fallback | direct
    verification_verdict: str  # passed | regenerated_passed | rejected | fallback | skipped
    permission_decision: str  # allowed | no_authorized_evidence | denied | skipped
    audit_status: str  # success | denied | failure
    security_events: list[dict[str, Any]]
    execution_trace: list[str]
    started_at: float
    total_latency_ms: int


@dataclass(frozen=True)
class OrchestratorResult:
    """Immutable final output returned by the 5-agent pipeline to ChatService."""

    query: str
    final_answer: str
    response_status: str
    permission_decision: str
    audit_status: str
    understanding: QueryUnderstandingResult
    retrieval: RetrievalResult | None
    generated: GeneratedAnswer | None
    verification: VerificationOutcome | None
    citations: tuple[CitationRef, ...]
    regeneration_attempts: int
    total_latency_ms: int
    execution_trace: tuple[str, ...]
    security_events: tuple[dict[str, Any], ...] = field(default_factory=tuple)


def route_after_understanding(state: AgentPipelineState) -> str:
    """Conditional LangGraph edge after Agent 1."""
    understanding = state["understanding"]
    if not understanding.requires_retrieval:
        return "agent3_direct_response"
    return "agent2_secure_retrieval"


def route_after_retrieval(state: AgentPipelineState) -> str:
    """Conditional LangGraph edge after Agent 2."""
    chunks = state.get("chunks", ())
    if not chunks:
        return "agent3_insufficient_evidence"
    return "agent3_generate_answer"


def route_after_verification(state: AgentPipelineState) -> str:
    """Conditional LangGraph edge after Agent 4 enforcing bounded regeneration limits."""
    verification = state["verification"]
    policy = state["policy"]
    attempt = state.get("attempt_number", 1)
    if verification.should_regenerate and attempt <= policy.max_regeneration_attempts:
        return "agent3_generate_answer"
    return "agent5_audit_finalize"


class MultiAgentOrchestrator:
    """LangGraph-backed 5-agent orchestrator with deterministic local fallback executor."""

    def __init__(
        self,
        *,
        query_agent: QueryUnderstandingAgent,
        answer_agent: AnswerGenerationAgent,
        verification_agent: HallucinationVerificationAgent,
        retrieve_fn: RetrieveCallable,
        use_langgraph: bool = True,
    ) -> None:
        self._query_agent = query_agent
        self._answer_agent = answer_agent
        self._verification_agent = verification_agent
        self._retrieve_fn = retrieve_fn
        self._use_langgraph = use_langgraph
        self._compiled_graph = self._build_langgraph() if use_langgraph else None

    async def _node_agent1_understand(self, state: AgentPipelineState) -> dict[str, Any]:
        trace = list(state.get("execution_trace", []))
        trace.append("agent1_understand_query")
        understanding = await self._query_agent.analyze(state["query"])
        return {
            "understanding": understanding,
            "execution_trace": trace,
        }

    async def _node_agent2_retrieve(self, state: AgentPipelineState) -> dict[str, Any]:
        trace = list(state.get("execution_trace", []))
        trace.append("agent2_secure_retrieval")
        retrieval = await self._retrieve_fn(state["understanding"])
        return {
            "retrieval": retrieval,
            "chunks": retrieval.chunks,
            "permission_decision": retrieval.permission_decision,
            "execution_trace": trace,
        }

    async def _node_agent3_direct(self, state: AgentPipelineState) -> dict[str, Any]:
        trace = list(state.get("execution_trace", []))
        trace.append("agent3_direct_response")
        understanding = state["understanding"]
        direct = self._answer_agent.generate_non_retrieval_response(understanding.intent)
        decision = "denied" if understanding.security_flag else "skipped"
        return {
            "generated": direct,
            "permission_decision": decision,
            "execution_trace": trace,
        }

    async def _node_agent3_insufficient(self, state: AgentPipelineState) -> dict[str, Any]:
        trace = list(state.get("execution_trace", []))
        trace.append("agent3_insufficient_evidence")
        # Calls generate with empty chunks -> guaranteed 0 LLM calls + canonical fallback message
        generated = await self._answer_agent.generate(
            query=state["query"],
            chunks=(),
            attempt_number=1,
        )
        return {
            "generated": generated,
            "attempt_number": 1,
            "execution_trace": trace,
        }

    async def _node_agent3_generate(self, state: AgentPipelineState) -> dict[str, Any]:
        trace = list(state.get("execution_trace", []))
        next_attempt = state.get("attempt_number", 0) + 1
        trace.append(f"agent3_generate_answer_attempt_{next_attempt}")

        generated = await self._answer_agent.generate(
            query=state["query"],
            chunks=state.get("chunks", ()),
            conversation_history=state.get("conversation_history", ()),
            verification_feedback=state.get("verification_feedback"),
            previous_unsupported_claims=state.get("unsupported_claims", ()),
            attempt_number=next_attempt,
        )
        return {
            "attempt_number": next_attempt,
            "generated": generated,
            "execution_trace": trace,
        }

    async def _node_agent4_verify(self, state: AgentPipelineState) -> dict[str, Any]:
        trace = list(state.get("execution_trace", []))
        attempt = state.get("attempt_number", 1)
        trace.append(f"agent4_verify_claims_attempt_{attempt}")

        generated = state["generated"]
        outcome = await asyncio.to_thread(
            self._verification_agent.verify,
            answer_text=generated.answer_text,
            chunks=state.get("chunks", ()),
            attempt_number=attempt,
            insufficient_evidence=generated.insufficient_evidence,
            policy_override=state["policy"],
        )
        return {
            "verification": outcome,
            "verification_feedback": outcome.regeneration_feedback,
            "unsupported_claims": outcome.unsupported_claim_texts,
            "execution_trace": trace,
        }

    async def _node_agent5_finalize(self, state: AgentPipelineState) -> dict[str, Any]:
        trace = list(state.get("execution_trace", []))
        trace.append("agent5_audit_finalize")

        understanding = state["understanding"]
        generated = state.get("generated")
        verification = state.get("verification")
        chunks = state.get("chunks", ())
        security_events: list[dict[str, Any]] = []

        # 1. Record security event if Agent 1 blocked a prompt-injection or bypass probe
        if understanding.security_flag:
            security_events.append(
                {
                    "event_type": "prompt_injection_query_blocked",
                    "severity": "high",
                    "description": "Agent 1 blocked a prompt-injection or authorization-bypass query.",
                    "metadata": {
                        "signals": list(understanding.security_signals),
                        "intent": understanding.intent.value,
                        "query_preview": state["query"][:200],
                    },
                }
            )

        # 2. Record security notice if any authorized retrieved chunk carried indirect injection patterns
        flagged_chunk_ids = [str(c.chunk_id) for c in chunks if c.injection_risk_flagged]
        if flagged_chunk_ids:
            security_events.append(
                {
                    "event_type": "indirect_prompt_injection_contained",
                    "severity": "medium",
                    "description": "Retrieved authorized chunk(s) contained flagged prompt-injection text; sandboxed by Agent 3.",
                    "metadata": {
                        "chunk_ids": flagged_chunk_ids,
                        "count": len(flagged_chunk_ids),
                    },
                }
            )

        # 3. Determine canonical DB-valid response_status, verification_verdict, citations & audit_status
        if not understanding.requires_retrieval:
            final_answer = generated.answer_text if generated else INSUFFICIENT_EVIDENCE_MESSAGE
            final_citations: tuple[CitationRef, ...] = ()
            response_status = "direct"
            verification_verdict = "skipped"
            permission_decision = "denied" if understanding.security_flag else "skipped"
            audit_status = "denied" if understanding.security_flag else "success"
        elif not chunks or (generated is not None and generated.insufficient_evidence):
            final_answer = INSUFFICIENT_EVIDENCE_MESSAGE
            final_citations = ()
            response_status = "fallback"
            verification_verdict = "fallback"
            permission_decision = state.get("permission_decision", "no_authorized_evidence")
            audit_status = "success"
        elif verification is not None and verification.verdict in {"passed", "regenerated_passed"}:
            final_answer = verification.final_answer_text
            final_citations = generated.citations if generated else ()
            response_status = (
                "verified" if verification.verdict == "passed" else "regenerated_verified"
            )
            verification_verdict = verification.verdict
            permission_decision = state.get("permission_decision", "allowed")
            audit_status = "success"
        else:
            # Rejected after exhausting bounded regeneration attempts -> safe canonical fallback
            final_answer = INSUFFICIENT_EVIDENCE_MESSAGE
            final_citations = ()
            response_status = "fallback"
            verification_verdict = "rejected"
            permission_decision = state.get("permission_decision", "allowed")
            audit_status = "success"
            if verification is not None:
                security_events.append(
                    {
                        "event_type": "hallucination_rejected",
                        "severity": "medium",
                        "description": (
                            f"Agent 4 rejected unverified answer after {verification.attempt_number} attempt(s) "
                            f"(faithfulness={verification.faithfulness_score:.2f}, "
                            f"contradicted={verification.contradicted_claims})."
                        ),
                        "metadata": {
                            "faithfulness_score": verification.faithfulness_score,
                            "contradicted_claims": verification.contradicted_claims,
                            "neutral_claims": verification.neutral_claims,
                            "attempts": verification.attempt_number,
                        },
                    }
                )

        total_latency_ms = int((time.perf_counter() - state["started_at"]) * 1000)

        return {
            "final_answer": final_answer,
            "final_citations": final_citations,
            "response_status": response_status,
            "verification_verdict": verification_verdict,
            "permission_decision": permission_decision,
            "audit_status": audit_status,
            "security_events": security_events,
            "execution_trace": trace,
            "total_latency_ms": total_latency_ms,
        }

    def _build_langgraph(self) -> Any:
        """Compile the 5-agent workflow using LangGraph StateGraph when installed."""
        try:
            from langgraph.graph import END, StateGraph
        except ImportError:
            return None

        graph = StateGraph(AgentPipelineState)
        graph.add_node("agent1_understand_query", self._node_agent1_understand)
        graph.add_node("agent2_secure_retrieval", self._node_agent2_retrieve)
        graph.add_node("agent3_direct_response", self._node_agent3_direct)
        graph.add_node("agent3_insufficient_evidence", self._node_agent3_insufficient)
        graph.add_node("agent3_generate_answer", self._node_agent3_generate)
        graph.add_node("agent4_verify_claims", self._node_agent4_verify)
        graph.add_node("agent5_audit_finalize", self._node_agent5_finalize)

        graph.set_entry_point("agent1_understand_query")
        graph.add_conditional_edges(
            "agent1_understand_query",
            route_after_understanding,
            {
                "agent3_direct_response": "agent3_direct_response",
                "agent2_secure_retrieval": "agent2_secure_retrieval",
            },
        )
        graph.add_conditional_edges(
            "agent2_secure_retrieval",
            route_after_retrieval,
            {
                "agent3_insufficient_evidence": "agent3_insufficient_evidence",
                "agent3_generate_answer": "agent3_generate_answer",
            },
        )
        graph.add_edge("agent3_direct_response", "agent5_audit_finalize")
        graph.add_edge("agent3_insufficient_evidence", "agent5_audit_finalize")
        graph.add_edge("agent3_generate_answer", "agent4_verify_claims")
        graph.add_conditional_edges(
            "agent4_verify_claims",
            route_after_verification,
            {
                "agent3_generate_answer": "agent3_generate_answer",
                "agent5_audit_finalize": "agent5_audit_finalize",
            },
        )
        graph.add_edge("agent5_audit_finalize", END)
        return graph.compile()

    async def _run_fallback_state_machine(self, state: AgentPipelineState) -> AgentPipelineState:
        """Execute identical graph nodes & conditional edges when langgraph is unavailable in test envs."""
        current: dict[str, Any] = dict(state)
        current.update(await self._node_agent1_understand(current))  # type: ignore[arg-type]

        next_step = route_after_understanding(current)  # type: ignore[arg-type]
        if next_step == "agent3_direct_response":
            current.update(await self._node_agent3_direct(current))  # type: ignore[arg-type]
            current.update(await self._node_agent5_finalize(current))  # type: ignore[arg-type]
            return current  # type: ignore[return-value]

        current.update(await self._node_agent2_retrieve(current))  # type: ignore[arg-type]
        after_ret = route_after_retrieval(current)  # type: ignore[arg-type]
        if after_ret == "agent3_insufficient_evidence":
            current.update(await self._node_agent3_insufficient(current))  # type: ignore[arg-type]
            current.update(await self._node_agent5_finalize(current))  # type: ignore[arg-type]
            return current  # type: ignore[return-value]

        while True:
            current.update(await self._node_agent3_generate(current))  # type: ignore[arg-type]
            current.update(await self._node_agent4_verify(current))  # type: ignore[arg-type]
            after_ver = route_after_verification(current)  # type: ignore[arg-type]
            if after_ver != "agent3_generate_answer":
                break

        current.update(await self._node_agent5_finalize(current))  # type: ignore[arg-type]
        return current  # type: ignore[return-value]

    async def run(
        self,
        *,
        query: str,
        policy: VerificationPolicy,
        conversation_history: Sequence[LLMMessage] = (),
    ) -> OrchestratorResult:
        """Execute the full 5-agent workflow and return an immutable OrchestratorResult."""
        initial_state: AgentPipelineState = {
            "query": query,
            "conversation_history": tuple(conversation_history),
            "policy": policy,
            "attempt_number": 0,
            "verification_feedback": None,
            "unsupported_claims": (),
            "execution_trace": [],
            "started_at": time.perf_counter(),
        }

        if self._compiled_graph is not None:
            final_state = await self._compiled_graph.ainvoke(initial_state)
        else:
            final_state = await self._run_fallback_state_machine(initial_state)

        attempts_taken = max(0, int(final_state.get("attempt_number", 1)) - 1)
        return OrchestratorResult(
            query=query,
            final_answer=final_state["final_answer"],
            response_status=final_state["response_status"],
            permission_decision=final_state["permission_decision"],
            audit_status=final_state["audit_status"],
            understanding=final_state["understanding"],
            retrieval=final_state.get("retrieval"),
            generated=final_state.get("generated"),
            verification=final_state.get("verification"),
            citations=final_state.get("final_citations", ()),
            regeneration_attempts=attempts_taken,
            total_latency_ms=int(final_state.get("total_latency_ms", 0)),
            execution_trace=tuple(final_state.get("execution_trace", ())),
            security_events=tuple(final_state.get("security_events", ())),
        )
