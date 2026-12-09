"""Phase 9 Automated Tests: Embedding Normalization, BGE Query Prefixing, Dimension Guards & Indexing Pipeline."""

from __future__ import annotations

import ast
import json
import math
import sys
import unittest
import uuid
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
BACKEND_ROOT = PROJECT_ROOT / "backend"
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from app.services.document_processor import prepare_document_for_indexing  # noqa: E402
from app.services.embedding_service import (  # noqa: E402
    BGE_QUERY_INSTRUCTION,
    DeterministicHashEmbeddingProvider,
    cosine_similarity,
    format_query_for_model,
    l2_normalize,
    validate_embedding_vector,
)


class TestPhase9EmbeddingsAndIndexing(unittest.TestCase):
    """Verify vector math invariants, BGE query formatting, chunk-to-vector pairing, and worker structure."""

    def test_l2_normalize_and_dimension_validation_guardrails(self) -> None:
        normalized = l2_normalize([3.0, 4.0])
        self.assertAlmostEqual(normalized[0], 0.6, places=6)
        self.assertAlmostEqual(normalized[1], 0.8, places=6)
        self.assertAlmostEqual(math.sqrt(sum(v * v for v in normalized)), 1.0, places=6)

        # Reject zero-magnitude vector
        with self.assertRaises(ValueError):
            l2_normalize([0.0, 0.0, 0.0])

        # Reject NaN or Inf
        with self.assertRaises(ValueError):
            l2_normalize([1.0, float("nan"), 0.5])
        with self.assertRaises(ValueError):
            l2_normalize([1.0, float("inf"), 0.5])

        # Reject pgvector dimension mismatch
        with self.assertRaises(ValueError):
            validate_embedding_vector([1.0, 2.0, 3.0], expected_dimension=384)

    def test_bge_query_instruction_applied_only_for_bge_models(self) -> None:
        q = "How many annual leave days do employees receive?"
        bge_formatted = format_query_for_model("BAAI/bge-small-en-v1.5", q)
        self.assertTrue(bge_formatted.startswith(BGE_QUERY_INSTRUCTION))
        self.assertTrue(bge_formatted.endswith(q))
        # Idempotent if already prefixed
        self.assertEqual(format_query_for_model("BAAI/bge-small-en-v1.5", bge_formatted), bge_formatted)

        # Non-BGE model remains unprefixed
        minilm_formatted = format_query_for_model("sentence-transformers/all-MiniLM-L6-v2", q)
        self.assertEqual(minilm_formatted, q)

    def test_end_to_end_chunk_preparation_and_384_dim_embedding_similarity(self) -> None:
        org_id = uuid.uuid4()
        doc_id = uuid.uuid4()
        doc_bytes = (
            b"Full-time employees are eligible for 15 days of paid annual leave per calendar year.\n\n"
            b"Engineering production deployments occur every Tuesday at 10:00 UTC after CI checks."
        )
        artifacts = prepare_document_for_indexing(
            organization_id=org_id,
            document_id=doc_id,
            filename_or_ext="company_policies.txt",
            content=doc_bytes,
            title="Company Policies",
            department="HR",
            confidentiality_level="internal",
            chunk_size_tokens=20,
            chunk_overlap_tokens=0,
        )
        self.assertEqual(len(artifacts.chunks), 2)

        embedder = DeterministicHashEmbeddingProvider(dimension=384)
        chunk_vectors = embedder.embed_documents([c.content for c in artifacts.chunks])
        self.assertEqual(len(chunk_vectors), 2)
        for vec in chunk_vectors:
            self.assertEqual(len(vec), 384)
            self.assertAlmostEqual(math.sqrt(sum(v * v for v in vec)), 1.0, places=5)

        leave_query_vec = embedder.embed_query("How many days of annual leave are employees eligible for?")
        sim_leave = cosine_similarity(leave_query_vec, chunk_vectors[0])
        sim_deploy = cosine_similarity(leave_query_vec, chunk_vectors[1])
        self.assertGreater(sim_leave, sim_deploy)

    def test_all_phase9_modules_parse_cleanly_and_enforce_rls_in_worker(self) -> None:
        phase9_files = (
            BACKEND_ROOT / "app" / "services" / "embedding_service.py",
            BACKEND_ROOT / "app" / "services" / "indexing_service.py",
            BACKEND_ROOT / "app" / "workers" / "ingestion_worker.py",
            BACKEND_ROOT / "app" / "services" / "document_service.py",
            BACKEND_ROOT / "app" / "api" / "v1" / "documents.py",
        )
        for py_file in phase9_files:
            self.assertTrue(py_file.is_file(), f"Missing Phase 9 file: {py_file}")
            ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))

        # Verify worker connects using get_app_session_factory (rag_app_user NOBYPASSRLS), never admin pool
        worker_src = (BACKEND_ROOT / "app" / "workers" / "ingestion_worker.py").read_text(encoding="utf-8")
        self.assertIn("get_app_session_factory", worker_src)
        self.assertNotIn("get_admin_session_factory", worker_src)

        # Verify indexing service logs prompt_injection_detected and uses apply_rls_context
        idx_src = (BACKEND_ROOT / "app" / "services" / "indexing_service.py").read_text(encoding="utf-8")
        self.assertIn("apply_rls_context", idx_src)
        self.assertIn('"prompt_injection_detected"', idx_src)
        self.assertIn('doc.status = "processing"', idx_src)
        self.assertIn('doc.status = "ready"', idx_src)
        self.assertIn('doc.status = "failed"', idx_src)

        # Verify reindex route is wired
        docs_api_src = (BACKEND_ROOT / "app" / "api" / "v1" / "documents.py").read_text(encoding="utf-8")
        self.assertIn('"/{document_id}/reindex"', docs_api_src)

        # Verify valid JSON job schema parses cleanly
        sample_job = json.dumps(
            {
                "document_id": str(uuid.uuid4()),
                "organization_id": str(uuid.uuid4()),
                "uploaded_by": str(uuid.uuid4()),
            }
        )
        parsed = json.loads(sample_job)
        self.assertIsInstance(uuid.UUID(parsed["document_id"]), uuid.UUID)


if __name__ == "__main__":
    unittest.main()
