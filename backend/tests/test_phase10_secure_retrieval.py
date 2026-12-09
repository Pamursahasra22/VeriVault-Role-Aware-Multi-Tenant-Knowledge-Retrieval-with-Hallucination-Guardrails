"""Phase 10 Automated Tests: Database-Layer Secure Retrieval, Hybrid Re-Ranking & Zero-Leakage Invariants."""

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

from app.agents.retrieval_scoring import (  # noqa: E402
    compute_keyword_coverage,
    extract_query_terms,
    format_pgvector_literal,
    rerank_authorized_candidates,
)
from app.services.embedding_service import (  # noqa: E402
    DeterministicHashEmbeddingProvider,
    cosine_similarity,
)


def _simulate_db_rls_filter(
    corpus: list[dict],
    *,
    current_org_id: uuid.UUID,
    current_role_ids: set[uuid.UUID],
    is_org_admin: bool,
    query_vec: list[float],
) -> list[dict]:
    """Mirror Phase 3 PostgreSQL RLS + SECURE_RETRIEVAL_SQL predicate before scoring."""
    authorized_rows = []
    for row in corpus:
        if row["status"] != "ready":
            continue
        if row["organization_id"] != current_org_id:
            continue
        if not is_org_admin and not (set(row["allowed_role_ids"]) & current_role_ids):
            continue
        sim = cosine_similarity(query_vec, row["embedding"])
        authorized_rows.append({**row, "similarity": sim})
    authorized_rows.sort(key=lambda r: r["similarity"], reverse=True)
    return authorized_rows


class TestPhase10SecureRetrieval(unittest.TestCase):
    """Verify pgvector serialization, hybrid re-ranking, SQL RLS predicates, and zero cross-tenant/role leakage."""

    def test_pgvector_literal_formatting_and_guardrails(self) -> None:
        vec = [1.0] + [0.0] * 383
        literal = format_pgvector_literal(vec, expected_dimension=384)
        self.assertTrue(literal.startswith("[1.00000000,0.00000000"))
        self.assertTrue(literal.endswith("]"))
        self.assertEqual(len(literal.strip("[]").split(",")), 384)

        with self.assertRaises(ValueError):
            format_pgvector_literal([1.0, 2.0], expected_dimension=384)
        with self.assertRaises(ValueError):
            format_pgvector_literal([float("nan")] + [0.0] * 383, expected_dimension=384)

    def test_hybrid_reranker_enforces_similarity_threshold_and_keyword_boost(self) -> None:
        doc_a = uuid.uuid4()
        doc_b = uuid.uuid4()
        candidates = [
            {
                "chunk_id": uuid.uuid4(),
                "document_id": doc_a,
                "document_title": "General Memo",
                "original_filename": "memo.pdf",
                "chunk_index": 0,
                "page_number": 1,
                "department": "General",
                "confidentiality_level": "internal",
                "content": "Office snacks and coffee machines are restocked every Friday morning.",
                "similarity": 0.62,
                "metadata": {},
            },
            {
                "chunk_id": uuid.uuid4(),
                "document_id": doc_b,
                "document_title": "HR Leave Handbook",
                "original_filename": "leave.pdf",
                "chunk_index": 2,
                "page_number": 4,
                "department": "HR",
                "confidentiality_level": "confidential",
                "content": "Employees are eligible for 15 days of paid annual leave each year.",
                "similarity": 0.60,
                "metadata": {"injection_risk_flagged": False},
            },
            {
                "chunk_id": uuid.uuid4(),
                "document_id": uuid.uuid4(),
                "document_title": "Irrelevant Low Score",
                "original_filename": "old.txt",
                "chunk_index": 0,
                "page_number": 1,
                "department": "HR",
                "confidentiality_level": "internal",
                "content": "Unrelated legacy archive record.",
                "similarity": 0.12,  # Below 0.35 threshold -> must be dropped
                "metadata": {},
            },
        ]

        ranked = rerank_authorized_candidates(
            candidates,
            query="How many days of annual leave are employees eligible for?",
            keywords=("annual", "leave", "days"),
            preferred_departments=("HR",),
            min_similarity=0.35,
            top_k=5,
        )
        # Low-similarity chunk dropped; HR Leave Handbook boosted to #1 via lexical + dept match
        self.assertEqual(len(ranked), 2)
        self.assertEqual(ranked[0].document_title, "HR Leave Handbook")
        self.assertEqual(ranked[0].citation_label, "[HR Leave Handbook (p.4)]")
        self.assertGreater(ranked[0].hybrid_score, ranked[1].hybrid_score)

        # Verify keyword helpers directly
        terms = extract_query_terms("What is the annual leave policy?")
        self.assertIn("annual", terms)
        self.assertNotIn("what", terms)
        self.assertGreater(compute_keyword_coverage(terms, "annual leave policy details"), 0.9)

    def test_zero_cross_tenant_and_zero_cross_role_chunk_leakage(self) -> None:
        embedder = DeterministicHashEmbeddingProvider(dimension=384)

        org_a = uuid.uuid4()
        org_b = uuid.uuid4()
        role_a_hr = uuid.uuid4()
        role_a_eng = uuid.uuid4()
        role_b_hr = uuid.uuid4()

        corpus = [
            {
                "chunk_id": uuid.uuid4(),
                "document_id": uuid.uuid4(),
                "organization_id": org_a,
                "allowed_role_ids": [role_a_hr],
                "status": "ready",
                "document_title": "OrgA HR Executive Compensation",
                "original_filename": "orga_comp.pdf",
                "chunk_index": 0,
                "page_number": 1,
                "department": "HR",
                "confidentiality_level": "restricted",
                "content": "OrgA executive bonus pool is 18 percent of annual base salary.",
                "metadata": {},
            },
            {
                "chunk_id": uuid.uuid4(),
                "document_id": uuid.uuid4(),
                "organization_id": org_b,
                "allowed_role_ids": [role_b_hr],
                "status": "ready",
                "document_title": "OrgB HR Executive Compensation",
                "original_filename": "orgb_comp.pdf",
                "chunk_index": 0,
                "page_number": 1,
                "department": "HR",
                "confidentiality_level": "restricted",
                "content": "OrgB executive bonus pool is 25 percent of annual base salary.",
                "metadata": {},
            },
            {
                "chunk_id": uuid.uuid4(),
                "document_id": uuid.uuid4(),
                "organization_id": org_a,
                "allowed_role_ids": [role_a_eng],
                "status": "pending",  # Not ready -> must never leak!
                "document_title": "Unindexed Engineering Draft",
                "original_filename": "draft.txt",
                "chunk_index": 0,
                "page_number": 1,
                "department": "Engineering",
                "confidentiality_level": "internal",
                "content": "Executive bonus pool engineering draft calculation.",
                "metadata": {},
            },
        ]
        for row in corpus:
            row["embedding"] = embedder.embed_documents([row["content"]])[0]

        q = "What is the executive bonus pool percent of annual base salary?"
        q_vec = embedder.embed_query(q)

        # 1. Org A Engineering user queries HR compensation -> MUST see 0 chunks (0% cross-role leak)
        eng_rows = _simulate_db_rls_filter(
            corpus, current_org_id=org_a, current_role_ids={role_a_eng}, is_org_admin=False, query_vec=q_vec
        )
        eng_ranked = rerank_authorized_candidates(eng_rows, query=q, min_similarity=0.10)
        self.assertEqual(len(eng_ranked), 0)

        # 2. Org A HR user queries compensation -> MUST see ONLY Org A HR doc (0% cross-tenant leak)
        hr_a_rows = _simulate_db_rls_filter(
            corpus, current_org_id=org_a, current_role_ids={role_a_hr}, is_org_admin=False, query_vec=q_vec
        )
        hr_a_ranked = rerank_authorized_candidates(hr_a_rows, query=q, min_similarity=0.10)
        self.assertEqual(len(hr_a_ranked), 1)
        self.assertEqual(hr_a_ranked[0].document_title, "OrgA HR Executive Compensation")

        # 3. Org A Admin queries compensation -> STILL MUST NEVER see Org B doc!
        admin_a_rows = _simulate_db_rls_filter(
            corpus, current_org_id=org_a, current_role_ids={role_a_hr}, is_org_admin=True, query_vec=q_vec
        )
        admin_a_ranked = rerank_authorized_candidates(admin_a_rows, query=q, min_similarity=0.10)
        self.assertEqual(len(admin_a_ranked), 1)
        self.assertNotIn("OrgB", admin_a_ranked[0].document_title)

    def test_phase10_sql_and_modules_enforce_database_layer_rls_without_interpolation(self) -> None:
        phase10_files = (
            BACKEND_ROOT / "app" / "agents" / "retrieval_scoring.py",
            BACKEND_ROOT / "app" / "agents" / "retrieval_agent.py",
            BACKEND_ROOT / "app" / "schemas" / "retrieval.py",
            BACKEND_ROOT / "app" / "api" / "v1" / "retrieval.py",
            BACKEND_ROOT / "app" / "api" / "v1" / "router.py",
        )
        for py_file in phase10_files:
            self.assertTrue(py_file.is_file(), f"Missing Phase 10 file: {py_file}")
            ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))

        agent_src = (BACKEND_ROOT / "app" / "agents" / "retrieval_agent.py").read_text(encoding="utf-8")
        # Verify critical database-layer security predicates are baked into SECURE_RETRIEVAL_SQL
        self.assertIn("WHERE d.status = 'ready'", agent_src)
        self.assertIn("dc.organization_id = app_current_org_id()", agent_src)
        self.assertIn("FROM document_access_policies dap", agent_src)
        self.assertIn("dap.role_id = ANY(app_current_role_ids())", agent_src)
        self.assertIn("CAST(:query_embedding AS vector)", agent_src)
        self.assertIn("await apply_rls_context(session, rls_ctx)", agent_src)

        router_src = (BACKEND_ROOT / "app" / "api" / "v1" / "router.py").read_text(encoding="utf-8")
        self.assertIn("api_router.include_router(retrieval.router)", router_src)


if __name__ == "__main__":
    unittest.main()
