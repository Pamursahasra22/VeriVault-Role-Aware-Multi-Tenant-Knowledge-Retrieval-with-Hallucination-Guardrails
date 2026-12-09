"""Phase 13 Automated Tests: Agent 4 (DeBERTa-v3 NLI Claim Verification, Thresholds & Rejection Policy)."""

from __future__ import annotations

import ast
import sys
import unittest
import uuid
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
BACKEND_ROOT = PROJECT_ROOT / "backend"
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from app.agents.answer_generation import INSUFFICIENT_EVIDENCE_MESSAGE  # noqa: E402
from app.agents.claim_splitter import extract_atomic_claims  # noqa: E402
from app.agents.retrieval_scoring import RetrievedEvidenceChunk  # noqa: E402
from app.agents.verification_agent import (  # noqa: E402
    ClaimVerdict,
    HallucinationVerificationAgent,
    VerificationPolicy,
)
from app.services.nli_service import (  # noqa: E402
    HeuristicTestNLIProvider,
    detect_numeric_or_polarity_contradiction,
    map_logits_to_nli_score,
)


def _chunk(title: str, content: str, page: int = 1) -> RetrievedEvidenceChunk:
    return RetrievedEvidenceChunk(
        chunk_id=uuid.uuid4(),
        document_id=uuid.uuid4(),
        document_title=title,
        original_filename=f"{title.lower().replace(' ', '_')}.pdf",
        chunk_index=0,
        page_number=page,
        department="HR",
        confidentiality_level="confidential",
        content=content,
        vector_similarity=0.88,
        hybrid_score=0.91,
    )


class TestPhase13HallucinationVerification(unittest.TestCase):
    """Verify claim splitting, NLI entailment/contradiction/neutral mapping, faithfulness score, and rejection policies."""

    def test_master_prompt_annual_leave_supported_vs_contradicted_example(self) -> None:
        source = _chunk(
            "HR Leave Handbook",
            "Employees are eligible for 15 days of annual leave.",
            page=4,
        )
        policy = VerificationPolicy(
            min_faithfulness_score=0.85,
            min_entailment_probability=0.60,
            max_contradiction_probability=0.50,
            max_regeneration_attempts=2,
        )
        agent = HallucinationVerificationAgent(
            nli_provider=HeuristicTestNLIProvider(),
            policy=policy,
        )

        # 1. Correct AI answer -> SUPPORTED, faithfulness = 1.0, verdict = passed
        ok = agent.verify(
            answer_text="Employees receive 15 days of annual leave [S1].",
            chunks=(source,),
            attempt_number=1,
        )
        self.assertEqual(ok.verdict, "passed")
        self.assertEqual(ok.faithfulness_score, 1.0)
        self.assertEqual(ok.supported_claims, 1)
        self.assertEqual(ok.contradicted_claims, 0)
        self.assertFalse(ok.should_regenerate)
        self.assertEqual(ok.claims[0].verdict, ClaimVerdict.SUPPORTED)
        self.assertEqual(ok.claims[0].best_source_tag, "S1")

        # 2. Contradicted AI answer (25 days vs 15 days) on attempt 1 -> CONTRADICTED, triggers regeneration
        bad_attempt_1 = agent.verify(
            answer_text="Employees receive 25 days of annual leave [S1].",
            chunks=(source,),
            attempt_number=1,
        )
        self.assertEqual(bad_attempt_1.verdict, "needs_regeneration")
        self.assertEqual(bad_attempt_1.contradicted_claims, 1)
        self.assertEqual(bad_attempt_1.faithfulness_score, 0.0)
        self.assertTrue(bad_attempt_1.should_regenerate)
        self.assertEqual(bad_attempt_1.claims[0].verdict, ClaimVerdict.CONTRADICTED)
        self.assertIn("25 days", bad_attempt_1.unsupported_claim_texts[0])

        # 3. Still contradicted after exhausting max_regeneration_attempts -> REJECTED + canonical fallback
        bad_exhausted = agent.verify(
            answer_text="Employees receive 25 days of annual leave [S1].",
            chunks=(source,),
            attempt_number=3,
        )
        self.assertEqual(bad_exhausted.verdict, "rejected")
        self.assertFalse(bad_exhausted.should_regenerate)
        self.assertEqual(bad_exhausted.final_answer_text, INSUFFICIENT_EVIDENCE_MESSAGE)

        # 4. Fixed on attempt 2 -> REGENERATED_PASSED
        fixed_attempt_2 = agent.verify(
            answer_text="Employees receive 15 days of annual leave [S1].",
            chunks=(source,),
            attempt_number=2,
        )
        self.assertEqual(fixed_attempt_2.verdict, "regenerated_passed")
        self.assertEqual(fixed_attempt_2.faithfulness_score, 1.0)

    def test_mixed_supported_and_unsupported_claims_calculates_exact_faithfulness(self) -> None:
        source = _chunk(
            "HR Leave Handbook",
            "Employees are eligible for 15 days of annual leave.",
        )
        agent = HallucinationVerificationAgent(
            nli_provider=HeuristicTestNLIProvider(),
            policy=VerificationPolicy(min_faithfulness_score=0.85, max_regeneration_attempts=1),
        )
        answer = (
            "Employees receive 15 days of annual leave [S1]. "
            "Every employee also receives a private corporate helicopter for commuting."
        )
        res = agent.verify(answer_text=answer, chunks=(source,), attempt_number=1)
        self.assertEqual(res.total_claims, 2)
        self.assertEqual(res.supported_claims, 1)
        self.assertEqual(res.neutral_claims, 1)
        self.assertEqual(res.contradicted_claims, 0)
        self.assertEqual(res.faithfulness_score, 0.5)
        self.assertEqual(res.verdict, "needs_regeneration")
        self.assertTrue(res.should_regenerate)
        self.assertEqual(len(res.unsupported_claim_texts), 1)
        self.assertIn("helicopter", res.unsupported_claim_texts[0])

    def test_nli_logit_mapping_supports_both_2class_and_3class_deberta_checkpoints(self) -> None:
        premise = "Employees are eligible for 15 days of annual leave."
        contradicted_hyp = "Employees receive 25 days of annual leave."
        unrelated_hyp = "The cafeteria serves vegan soup on Thursdays."

        # 2-class DocNLI checkpoint (MoritzLaurer/DeBERTa-v3-small-mnli-fever-docnli-ling-2c)
        score_2c_contra = map_logits_to_nli_score(
            {"entailment": 0.05, "not_entailment": 0.95},
            premise=premise,
            hypothesis=contradicted_hyp,
            model_name="MoritzLaurer/DeBERTa-v3-small-mnli-fever-docnli-ling-2c",
        )
        self.assertGreaterEqual(score_2c_contra.contradiction, 0.90)

        score_2c_neutral = map_logits_to_nli_score(
            {"entailment": 0.08, "not_entailment": 0.92},
            premise=premise,
            hypothesis=unrelated_hyp,
            model_name="MoritzLaurer/DeBERTa-v3-small-mnli-fever-docnli-ling-2c",
        )
        self.assertGreaterEqual(score_2c_neutral.neutral, 0.90)
        self.assertEqual(score_2c_neutral.contradiction, 0.0)

        # 3-class MNLI checkpoint (entailment / neutral / contradiction)
        score_3c = map_logits_to_nli_score(
            {"ENTAILMENT": 0.91, "NEUTRAL": 0.07, "CONTRADICTION": 0.02},
            premise=premise,
            hypothesis="Employees receive 15 days of annual leave.",
            model_name="MoritzLaurer/DeBERTa-v3-base-mnli-fever-anli",
        )
        self.assertAlmostEqual(score_3c.entailment, 0.91, places=3)
        self.assertAlmostEqual(score_3c.neutral, 0.07, places=3)
        self.assertAlmostEqual(score_3c.contradiction, 0.02, places=3)

        # Polarity flip detection
        self.assertTrue(
            detect_numeric_or_polarity_contradiction(
                "Contractors are not eligible for paid annual leave.",
                "Contractors are eligible for paid annual leave.",
            )
        )

    def test_atomic_claim_splitter_handles_abbreviations_bullets_and_citations(self) -> None:
        draft = (
            "Based on the provided documents:\n"
            "- Dr. Smith approved the U.S. budget increase of 12.5% for Q4 [S1].\n"
            "- Employees receive 15 days of annual leave [S2], while unused days up to 5 carry over into Q1 [S2]."
        )
        claims = extract_atomic_claims(draft)
        self.assertEqual(len(claims), 3)
        self.assertIn("Dr. Smith", claims[0].text)
        self.assertIn("12.5%", claims[0].text)
        self.assertEqual(claims[0].cited_tags, ("S1",))
        self.assertEqual(claims[1].cited_tags, ("S2",))
        self.assertIn("carry over", claims[2].text)

    def test_org_policy_overrides_and_phase13_modules_parse_cleanly(self) -> None:
        custom_policy = VerificationPolicy.from_org_settings(
            {
                "min_faithfulness_score": 0.92,
                "min_entailment_probability": 0.70,
                "max_contradiction_probability": 0.40,
                "max_regeneration_attempts": 1,
            }
        )
        self.assertEqual(custom_policy.min_faithfulness_score, 0.92)
        self.assertEqual(custom_policy.max_regeneration_attempts, 1)

        phase13_files = (
            BACKEND_ROOT / "app" / "services" / "nli_service.py",
            BACKEND_ROOT / "app" / "agents" / "claim_splitter.py",
            BACKEND_ROOT / "app" / "agents" / "verification_agent.py",
            BACKEND_ROOT / "app" / "schemas" / "verification.py",
            BACKEND_ROOT / "app" / "api" / "v1" / "retrieval.py",
        )
        for py_file in phase13_files:
            self.assertTrue(py_file.is_file(), f"Missing Phase 13 file: {py_file}")
            ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))

        nli_src = (BACKEND_ROOT / "app" / "services" / "nli_service.py").read_text(encoding="utf-8")
        self.assertNotIn("trust_remote_code=True", nli_src)

        retrieval_api_src = (BACKEND_ROOT / "app" / "api" / "v1" / "retrieval.py").read_text(
            encoding="utf-8"
        )
        self.assertIn('@router.post("/verify-claims"', retrieval_api_src)
        self.assertIn("asyncio.to_thread", retrieval_api_src)


if __name__ == "__main__":
    unittest.main()
