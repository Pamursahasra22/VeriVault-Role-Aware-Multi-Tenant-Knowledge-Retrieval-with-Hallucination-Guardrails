"""Phase 15 Automated Tests: Agent 5 Anomaly Detection, Latency Percentiles, RBAC Codes & Monitoring APIs."""

from __future__ import annotations

import ast
import re
import sys
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
BACKEND_ROOT = PROJECT_ROOT / "backend"
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from app.agents.security_monitor import (  # noqa: E402
    UserActivitySnapshot,
    compute_average,
    compute_percentile,
    evaluate_suspicious_patterns,
)
from app.services.role_templates import ALL_PERMISSION_CODES  # noqa: E402


class TestPhase15MonitoringAndAnalytics(unittest.TestCase):
    """Verify Agent 5 behavioral anomaly alerts, exact P50/P95 math, and immutable monitoring routes."""

    def test_suspicious_access_pattern_detection_and_deduplication(self) -> None:
        # 1. Benign user activity -> 0 alerts
        benign = UserActivitySnapshot(
            denied_events_15m=1,
            prompt_injection_events_15m=0,
            zero_evidence_queries_10m=2,
            hallucination_rejections_30m=0,
        )
        self.assertEqual(evaluate_suspicious_patterns(benign), ())

        # 2. Malicious campaign hitting all 4 rules simultaneously
        malicious = UserActivitySnapshot(
            denied_events_15m=4,
            prompt_injection_events_15m=2,
            zero_evidence_queries_10m=6,
            hallucination_rejections_30m=3,
        )
        alerts = evaluate_suspicious_patterns(malicious)
        alert_map = {a.event_type: a for a in alerts}
        self.assertEqual(len(alerts), 4)
        self.assertEqual(alert_map["coordinated_prompt_injection_attack"].severity, "critical")
        self.assertEqual(alert_map["suspicious_access_burst"].severity, "high")
        self.assertEqual(alert_map["unauthorized_data_reconnaissance"].severity, "medium")
        self.assertEqual(alert_map["hallucination_spike_alert"].severity, "medium")

        # 3. Alert deduplication within rolling 15m window prevents alert flooding
        dedup = UserActivitySnapshot(
            denied_events_15m=5,
            prompt_injection_events_15m=3,
            zero_evidence_queries_10m=7,
            hallucination_rejections_30m=4,
            existing_alert_types_15m=frozenset(alert_map.keys()),
        )
        self.assertEqual(evaluate_suspicious_patterns(dedup), ())

    def test_exact_percentile_and_average_calculations(self) -> None:
        latencies = [100, 120, 150, 180, 200, 220, 250, 300, 400, 1000]
        self.assertEqual(compute_average(latencies, digits=2), 292.0)
        self.assertEqual(compute_percentile(latencies, 50.0), 210.0)
        self.assertEqual(compute_percentile(latencies, 95.0), 730.0)
        self.assertEqual(compute_percentile([], 95.0), 0.0)
        self.assertEqual(compute_average([]), 0.0)
        with self.assertRaises(ValueError):
            compute_percentile(latencies, 120.0)

    def test_all_api_require_permissions_match_seeded_rbac_catalog(self) -> None:
        api_dir = BACKEND_ROOT / "app" / "api" / "v1"
        perm_re = re.compile(r'require_permissions\(([^)]+)\)')
        literal_re = re.compile(r'"([a-z]+:[a-z]+)"')
        seeded = set(ALL_PERMISSION_CODES)

        for route_file in api_dir.glob("*.py"):
            src = route_file.read_text(encoding="utf-8")
            for call_args in perm_re.findall(src):
                for code in literal_re.findall(call_args):
                    self.assertIn(
                        code,
                        seeded,
                        f"Unknown permission code '{code}' referenced in {route_file.name}",
                    )

    def test_phase15_modules_parse_cleanly_and_audit_routes_are_read_only(self) -> None:
        phase15_files = (
            BACKEND_ROOT / "app" / "agents" / "security_monitor.py",
            BACKEND_ROOT / "app" / "schemas" / "monitoring.py",
            BACKEND_ROOT / "app" / "services" / "monitoring_service.py",
            BACKEND_ROOT / "app" / "api" / "v1" / "monitoring.py",
            BACKEND_ROOT / "app" / "services" / "chat_service.py",
            BACKEND_ROOT / "app" / "api" / "v1" / "router.py",
        )
        for py_file in phase15_files:
            self.assertTrue(py_file.is_file(), f"Missing Phase 15 file: {py_file}")
            ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))

        mon_api_src = (BACKEND_ROOT / "app" / "api" / "v1" / "monitoring.py").read_text(
            encoding="utf-8"
        )
        # Enforce append-only compliance: no DELETE/PATCH/PUT routes exposed on audit/security logs
        self.assertNotIn("@router.delete", mon_api_src)
        self.assertNotIn("@router.patch", mon_api_src)
        self.assertNotIn("@router.put", mon_api_src)
        self.assertIn('@router.get("/analytics/overview"', mon_api_src)
        self.assertIn('@router.get("/ai-performance"', mon_api_src)
        self.assertIn('@router.get("/audit-logs"', mon_api_src)
        self.assertIn('@router.get("/security-events"', mon_api_src)

        router_src = (BACKEND_ROOT / "app" / "api" / "v1" / "router.py").read_text(encoding="utf-8")
        self.assertIn("api_router.include_router(monitoring.router)", router_src)


if __name__ == "__main__":
    unittest.main()
