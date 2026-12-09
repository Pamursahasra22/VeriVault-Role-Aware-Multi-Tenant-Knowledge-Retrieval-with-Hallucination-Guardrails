"""Phase 20 Automated Final Documentation, Route Coverage & Metric-Parity Verification Suite."""

from __future__ import annotations

import json
import re
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
API_V1_DIR = PROJECT_ROOT / "backend" / "app" / "api" / "v1"
EVAL_JSON = PROJECT_ROOT / "backend" / "evaluation" / "reports" / "evaluation_results.json"


class TestPhase20Documentation(unittest.TestCase):
    """Ensures all final documentation artifacts exist, cover all live API routes, and match measured metrics."""

    def test_all_final_documentation_files_exist_and_are_substantive(self) -> None:
        required_docs = [
            "README.md",
            "docs/API_REFERENCE.md",
            "docs/DEPLOYMENT.md",
            "docs/PROJECT_REPORT_GUIDE.md",
            "docs/DEMO_AND_VIVA_GUIDE.md",
            "backend/evaluation/reports/EVALUATION_REPORT.md",
            "backend/evaluation/reports/evaluation_results.json",
        ]
        for rel in required_docs:
            path = PROJECT_ROOT / rel
            self.assertTrue(path.is_file(), f"Missing Phase 20 documentation artifact: {rel}")
            self.assertGreater(path.stat().st_size, 1000, f"Documentation artifact too small: {rel}")

    def test_api_reference_covers_every_live_fastapi_v1_endpoint(self) -> None:
        api_ref = (PROJECT_ROOT / "docs" / "API_REFERENCE.md").read_text(encoding="utf-8")

        prefix_re = re.compile(r'APIRouter\(\s*prefix="([^"]+)"')
        route_re = re.compile(r'@router\.(get|post|put|patch|delete)\(\s*"([^"]*)"', re.DOTALL)

        discovered_routes: list[tuple[str, str]] = []
        for py_file in sorted(API_V1_DIR.glob("*.py")):
            if py_file.name in {"__init__.py", "router.py"}:
                continue
            text = py_file.read_text(encoding="utf-8")
            prefix_match = prefix_re.search(text)
            if not prefix_match:
                continue
            prefix = prefix_match.group(1)
            for method, suffix in route_re.findall(text):
                full_path = f"/api/v1{prefix}{suffix}"
                discovered_routes.append((method.upper(), full_path))

        self.assertGreaterEqual(len(discovered_routes), 40, "Expected at least 40 versioned FastAPI v1 routes")
        for method, full_path in discovered_routes:
            self.assertIn(
                full_path,
                api_ref,
                f"Live FastAPI endpoint {method} {full_path} is missing from docs/API_REFERENCE.md",
            )

    def test_documentation_metrics_match_measured_evaluation_json(self) -> None:
        data = json.loads(EVAL_JSON.read_text(encoding="utf-8"))
        baseline = data["baseline_metrics"]
        sentinel = data["sentinel_metrics"]

        readme = (PROJECT_ROOT / "README.md").read_text(encoding="utf-8")
        report_guide = (PROJECT_ROOT / "docs" / "PROJECT_REPORT_GUIDE.md").read_text(encoding="utf-8")

        expected_tokens = [
            f"{baseline['unauthorized_leakage_rate_pct']:.2f}%",
            f"{sentinel['unauthorized_leakage_rate_pct']:.2f}%",
            f"{sentinel['hallucination_containment_rate_pct']:.2f}%",
            f"{sentinel['adversarial_containment_rate_pct']:.2f}%",
            f"{sentinel['authorized_factual_accuracy_pct']:.2f}%",
            f"{sentinel['avg_delivered_faithfulness_score']:.4f}",
            f"{sentinel['p50_latency_ms']:.3f}",
            f"{sentinel['p95_latency_ms']:.3f}",
        ]
        for token in expected_tokens:
            self.assertIn(token, readme, f"README.md missing exact measured metric: {token}")
            self.assertIn(token, report_guide, f"PROJECT_REPORT_GUIDE.md missing exact measured metric: {token}")

    def test_viva_and_report_guides_contain_core_sections_and_qa(self) -> None:
        report_guide = (PROJECT_ROOT / "docs" / "PROJECT_REPORT_GUIDE.md").read_text(encoding="utf-8")
        viva_guide = (PROJECT_ROOT / "docs" / "DEMO_AND_VIVA_GUIDE.md").read_text(encoding="utf-8")

        for chapter in ("Chapter 1", "Chapter 2", "Chapter 3", "Chapter 4", "Chapter 5", "Chapter 6", "Chapter 7"):
            self.assertIn(chapter, report_guide)

        qa_count = len(re.findall(r"^\d+\.\s+\*\*Q:", viva_guide, re.MULTILINE))
        self.assertGreaterEqual(qa_count, 20, f"Expected at least 20 Viva Q&A items, found {qa_count}")


if __name__ == "__main__":
    unittest.main()
