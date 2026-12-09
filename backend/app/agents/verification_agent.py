"""Agent 4: Hallucination Verification Agent (DeBERTa-v3 NLI Claim-Level Guardrails).

Responsibilities:
- Split generated answers into atomic factual claims (never relying on vector similarity as factual proof).
- Score every (source passage, claim) pair with DeBERTa-v3 NLI (entailment / neutral / contradiction).
- Map every claim to its strongest supporting or contradicting authorized evidence passage.
- Compute real faithfulness_score = supported_claims / total_claims.
- Enforce configurable organization/system thresholds, reject contradictions, trigger bounded
  regeneration via Agent 3, and enforce canonical insufficient-evidence fallback on exhaustion.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from enum import Enum
from typing import Any, Sequence

from app.agents.answer_generation import INSUFFICIENT_EVIDENCE_MESSAGE, build_source_index
from app.agents.claim_splitter import extract_atomic_claims
from app.agents.retrieval_scoring import RetrievedEvidenceChunk
from app.services.nli_service import NLIProviderProtocol, NLIScore


class ClaimVerdict(str, Enum):
    """Per-claim NLI verification classification."""

    SUPPORTED = "supported"
    CONTRADICTED = "contradicted"
    NOT_SUPPORTED = "not_supported"


@dataclass(frozen=True)
class VerificationPolicy:
    """Configurable faithfulness & contradiction thresholds (system defaults + org overrides)."""

    min_faithfulness_score: float = 0.85
    min_entailment_probability: float = 0.60
    max_contradiction_probability: float = 0.50
    max_regeneration_attempts: int = 2

    @classmethod
    def from_org_settings(
        cls,
        org_settings: dict[str, Any] | None,
        *,
        default_min_faithfulness: float = 0.85,
        default_min_entailment: float = 0.60,
        default_max_contradiction: float = 0.50,
        default_max_regenerations: int = 2,
    ) -> VerificationPolicy:
        cfg = org_settings or {}
        return cls(
            min_faithfulness_score=float(cfg.get("min_faithfulness_score", default_min_faithfulness)),
            min_entailment_probability=float(
                cfg.get("min_entailment_probability", default_min_entailment)
            ),
            max_contradiction_probability=float(
                cfg.get("max_contradiction_probability", default_max_contradiction)
            ),
            max_regeneration_attempts=int(
                cfg.get("max_regeneration_attempts", default_max_regenerations)
            ),
        )


@dataclass(frozen=True)
class ClaimVerificationDetail:
    """Evidence-mapped NLI verification detail for a single factual claim."""

    claim_text: str
    verdict: ClaimVerdict
    entailment_score: float
    contradiction_score: float
    neutral_score: float
    best_source_tag: str | None = None
    best_document_id: str | None = None
    best_chunk_id: str | None = None
    best_document_title: str | None = None
    evidence_excerpt: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "claim_text": self.claim_text,
            "verdict": self.verdict.value,
            "entailment_score": self.entailment_score,
            "contradiction_score": self.contradiction_score,
            "neutral_score": self.neutral_score,
            "best_source_tag": self.best_source_tag,
            "best_document_id": self.best_document_id,
            "best_chunk_id": self.best_chunk_id,
            "best_document_title": self.best_document_title,
            "evidence_excerpt": self.evidence_excerpt,
        }


@dataclass(frozen=True)
class VerificationOutcome:
    """Complete Agent 4 verification report persisted in verification_results."""

    verdict: str  # passed | regenerated_passed | needs_regeneration | rejected | fallback | skipped
    faithfulness_score: float
    total_claims: int
    supported_claims: int
    contradicted_claims: int
    neutral_claims: int
    claims: tuple[ClaimVerificationDetail, ...]
    should_regenerate: bool
    final_answer_text: str
    regeneration_feedback: str | None
    unsupported_claim_texts: tuple[str, ...]
    verification_latency_ms: int
    attempt_number: int
    nli_model_name: str


class HallucinationVerificationAgent:
    """Agent 4: Verifies every factual claim against authorized passages using DeBERTa-v3 NLI."""

    def __init__(
        self,
        nli_provider: NLIProviderProtocol,
        policy: VerificationPolicy | None = None,
    ) -> None:
        self._nli = nli_provider
        self._policy = policy or VerificationPolicy()

    def verify(
        self,
        *,
        answer_text: str,
        chunks: Sequence[RetrievedEvidenceChunk],
        attempt_number: int = 1,
        insufficient_evidence: bool = False,
        policy_override: VerificationPolicy | None = None,
    ) -> VerificationOutcome:
        """Verify an Agent 3 draft against authorized chunks and enforce rejection/retry policy."""
        start_ts = time.perf_counter()
        policy = policy_override or self._policy

        if insufficient_evidence or answer_text.strip() == INSUFFICIENT_EVIDENCE_MESSAGE:
            return VerificationOutcome(
                verdict="fallback",
                faithfulness_score=1.0,
                total_claims=0,
                supported_claims=0,
                contradicted_claims=0,
                neutral_claims=0,
                claims=(),
                should_regenerate=False,
                final_answer_text=INSUFFICIENT_EVIDENCE_MESSAGE,
                regeneration_feedback=None,
                unsupported_claim_texts=(),
                verification_latency_ms=int((time.perf_counter() - start_ts) * 1000),
                attempt_number=attempt_number,
                nli_model_name=self._nli.model_name,
            )

        if not chunks:
            return VerificationOutcome(
                verdict="rejected",
                faithfulness_score=0.0,
                total_claims=0,
                supported_claims=0,
                contradicted_claims=0,
                neutral_claims=0,
                claims=(),
                should_regenerate=False,
                final_answer_text=INSUFFICIENT_EVIDENCE_MESSAGE,
                regeneration_feedback="No authorized evidence passages available to verify claims.",
                unsupported_claim_texts=(),
                verification_latency_ms=int((time.perf_counter() - start_ts) * 1000),
                attempt_number=attempt_number,
                nli_model_name=self._nli.model_name,
            )

        claims = extract_atomic_claims(answer_text)
        if not claims:
            return VerificationOutcome(
                verdict="rejected",
                faithfulness_score=0.0,
                total_claims=0,
                supported_claims=0,
                contradicted_claims=0,
                neutral_claims=0,
                claims=(),
                should_regenerate=attempt_number <= policy.max_regeneration_attempts,
                final_answer_text=INSUFFICIENT_EVIDENCE_MESSAGE,
                regeneration_feedback="Answer contained no verifiable factual claims.",
                unsupported_claim_texts=(),
                verification_latency_ms=int((time.perf_counter() - start_ts) * 1000),
                attempt_number=attempt_number,
                nli_model_name=self._nli.model_name,
            )

        source_index = build_source_index(chunks)
        tagged_chunks = list(source_index.items())

        # Batch ALL (premise, hypothesis) pairs for a single efficient DeBERTa-v3 forward pass
        pairs: list[tuple[str, str]] = []
        pair_meta: list[tuple[int, str, RetrievedEvidenceChunk]] = []
        for claim_idx, claim in enumerate(claims):
            for tag, chunk in tagged_chunks:
                pairs.append((chunk.content, claim.text))
                pair_meta.append((claim_idx, tag, chunk))

        all_scores: list[NLIScore] = self._nli.predict_pairs(pairs)

        grouped: dict[int, list[tuple[str, RetrievedEvidenceChunk, NLIScore]]] = {
            idx: [] for idx in range(len(claims))
        }
        for (claim_idx, tag, chunk), score in zip(pair_meta, all_scores):
            grouped[claim_idx].append((tag, chunk, score))

        details: list[ClaimVerificationDetail] = []
        supported_count = 0
        contradicted_count = 0
        neutral_count = 0
        unsupported_texts: list[str] = []

        for claim_idx, claim in enumerate(claims):
            evaluations = grouped[claim_idx]
            cited_set = set(claim.cited_tags)

            # Find strongest entailing passage (small tie-breaker preference for explicitly cited tag)
            best_entail_tuple = max(
                evaluations,
                key=lambda item: (item[2].entailment, 1 if item[0] in cited_set else 0),
            )
            best_contra_tuple = max(
                evaluations,
                key=lambda item: (item[2].contradiction, 1 if item[0] in cited_set else 0),
            )

            best_entail_tag, best_entail_chunk, best_entail_score = best_entail_tuple
            best_contra_tag, best_contra_chunk, best_contra_score = best_contra_tuple

            is_contradicted = (
                best_contra_score.contradiction >= policy.max_contradiction_probability
                and best_contra_score.contradiction >= best_entail_score.entailment
            )
            is_supported = (
                not is_contradicted
                and best_entail_score.entailment >= policy.min_entailment_probability
            )

            if is_contradicted:
                verdict = ClaimVerdict.CONTRADICTED
                contradicted_count += 1
                unsupported_texts.append(claim.text)
                chosen_tag, chosen_chunk, chosen_score = (
                    best_contra_tag,
                    best_contra_chunk,
                    best_contra_score,
                )
            elif is_supported:
                verdict = ClaimVerdict.SUPPORTED
                supported_count += 1
                chosen_tag, chosen_chunk, chosen_score = (
                    best_entail_tag,
                    best_entail_chunk,
                    best_entail_score,
                )
            else:
                verdict = ClaimVerdict.NOT_SUPPORTED
                neutral_count += 1
                unsupported_texts.append(claim.text)
                chosen_tag, chosen_chunk, chosen_score = (
                    best_entail_tag,
                    best_entail_chunk,
                    best_entail_score,
                )

            excerpt = chosen_chunk.content.strip()
            if len(excerpt) > 260:
                excerpt = excerpt[:257].rstrip() + "..."

            details.append(
                ClaimVerificationDetail(
                    claim_text=claim.text,
                    verdict=verdict,
                    entailment_score=chosen_score.entailment,
                    contradiction_score=chosen_score.contradiction,
                    neutral_score=chosen_score.neutral,
                    best_source_tag=chosen_tag,
                    best_document_id=str(chosen_chunk.document_id),
                    best_chunk_id=str(chosen_chunk.chunk_id),
                    best_document_title=chosen_chunk.document_title,
                    evidence_excerpt=excerpt,
                )
            )

        total_claims = len(details)
        faithfulness_score = round(supported_count / total_claims, 4) if total_claims > 0 else 0.0
        passed_policy = (
            contradicted_count == 0 and faithfulness_score >= policy.min_faithfulness_score
        )

        elapsed_ms = int((time.perf_counter() - start_ts) * 1000)

        if passed_policy:
            final_verdict = "passed" if attempt_number == 1 else "regenerated_passed"
            return VerificationOutcome(
                verdict=final_verdict,
                faithfulness_score=faithfulness_score,
                total_claims=total_claims,
                supported_claims=supported_count,
                contradicted_claims=contradicted_count,
                neutral_claims=neutral_count,
                claims=tuple(details),
                should_regenerate=False,
                final_answer_text=answer_text,
                regeneration_feedback=None,
                unsupported_claim_texts=(),
                verification_latency_ms=elapsed_ms,
                attempt_number=attempt_number,
                nli_model_name=self._nli.model_name,
            )

        # Failed faithfulness or contradiction check -> regenerate if budget remains, else reject!
        can_retry = attempt_number <= policy.max_regeneration_attempts
        feedback = (
            f"Faithfulness score {faithfulness_score:.2f} (threshold {policy.min_faithfulness_score:.2f}) "
            f"with {contradicted_count} contradicted and {neutral_count} unsupported claim(s). "
            "Rewrite strictly using exact facts from <retrieved_evidence> or reply with the exact insufficient-evidence message."
        )

        return VerificationOutcome(
            verdict="needs_regeneration" if can_retry else "rejected",
            faithfulness_score=faithfulness_score,
            total_claims=total_claims,
            supported_claims=supported_count,
            contradicted_claims=contradicted_count,
            neutral_claims=neutral_count,
            claims=tuple(details),
            should_regenerate=can_retry,
            final_answer_text=answer_text if can_retry else INSUFFICIENT_EVIDENCE_MESSAGE,
            regeneration_feedback=feedback,
            unsupported_claim_texts=tuple(unsupported_texts),
            verification_latency_ms=elapsed_ms,
            attempt_number=attempt_number,
            nli_model_name=self._nli.model_name,
        )
