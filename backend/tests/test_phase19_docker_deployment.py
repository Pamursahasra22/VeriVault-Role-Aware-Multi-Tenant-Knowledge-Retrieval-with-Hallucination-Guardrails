"""Phase 19 Automated Dockerization & Production Deployment Security Verification Suite."""

from __future__ import annotations

import re
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]


class TestPhase19DockerDeployment(unittest.TestCase):
    """Validates Dockerfiles, .dockerignore, production docker-compose.yml, and security hardening."""

    def test_required_docker_and_deployment_files_exist(self) -> None:
        required = [
            "docker-compose.yml",
            "backend/Dockerfile",
            "backend/.dockerignore",
            "frontend/Dockerfile",
            "frontend/.dockerignore",
            "docs/DEPLOYMENT.md",
        ]
        for rel in required:
            path = PROJECT_ROOT / rel
            self.assertTrue(path.is_file(), f"Missing Phase 19 deployment artifact: {rel}")
            self.assertGreater(path.stat().st_size, 40)

    def test_backend_dockerfile_is_multistage_non_root_with_healthcheck(self) -> None:
        text = (PROJECT_ROOT / "backend" / "Dockerfile").read_text(encoding="utf-8")
        self.assertGreaterEqual(len(re.findall(r"^FROM\s+", text, re.MULTILINE)), 2)
        self.assertIn("USER appuser", text)
        self.assertIn("HEALTHCHECK", text)
        self.assertIn("/api/v1/health/live", text)
        self.assertIn("uvicorn", text)
        self.assertIn("app.main:app", text)

    def test_frontend_dockerfile_uses_standalone_build_non_root_and_healthcheck(self) -> None:
        next_cfg = (PROJECT_ROOT / "frontend" / "next.config.ts").read_text(encoding="utf-8")
        self.assertRegex(next_cfg, r'output:\s*["\']standalone["\']')

        text = (PROJECT_ROOT / "frontend" / "Dockerfile").read_text(encoding="utf-8")
        self.assertGreaterEqual(len(re.findall(r"^FROM\s+", text, re.MULTILINE)), 3)
        self.assertIn("USER nextjs", text)
        self.assertIn(".next/standalone", text)
        self.assertIn("ARG BACKEND_INTERNAL_URL=http://backend:8000", text)
        self.assertIn("HEALTHCHECK", text)
        self.assertIn('"node", "server.js"', text)

    def test_production_compose_topology_network_isolation_and_secret_hygiene(self) -> None:
        compose = (PROJECT_ROOT / "docker-compose.yml").read_text(encoding="utf-8")

        # All required production services defined
        for svc in ("postgres:", "redis:", "ollama:", "ollama-init:", "migrator:", "backend:", "worker:", "frontend:"):
            self.assertIn(f"  {svc}", compose, f"Missing service {svc} in docker-compose.yml")

        # Exact verified runtime commands
        self.assertIn('["alembic", "upgrade", "head"]', compose)
        self.assertIn('["python", "-m", "app.workers.ingestion_worker"]', compose)
        self.assertIn("BACKEND_INTERNAL_URL: http://backend:8000", compose)

        # Network isolation: internal_net must be strictly internal: true, plus model_egress_net & edge_net
        self.assertIn("internal_net:", compose)
        self.assertIn("internal: true", compose)
        self.assertIn("model_egress_net:", compose)
        self.assertIn("edge_net:", compose)
        self.assertIn("no-new-privileges:true", compose)

        # Zero hardcoded secrets: required env expansion syntax enforced
        self.assertIn("POSTGRES_ADMIN_PASSWORD:?", compose)
        self.assertIn("POSTGRES_APP_PASSWORD:?", compose)
        self.assertIn("REDIS_PASSWORD:?", compose)
        self.assertIn("JWT_SECRET_KEY:?", compose)
        self.assertNotIn("dev_admin_password", compose)
        self.assertNotIn("dev_redis_password", compose)

        # Only frontend port 3000 is published to host in production compose
        port_lines = re.findall(r'^\s*-\s*["\']?[^"\n]+:\d+["\']?', compose, re.MULTILINE)
        self.assertEqual(len(port_lines), 1, f"Expected only frontend port exposed, found: {port_lines}")
        self.assertIn(":3000", port_lines[0])


if __name__ == "__main__":
    unittest.main()
