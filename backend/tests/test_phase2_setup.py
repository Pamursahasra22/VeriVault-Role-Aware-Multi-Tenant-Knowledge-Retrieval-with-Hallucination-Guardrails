"""Phase 2 Automated Tests: Project Structure, Environment Template & Validator Security Checks."""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
BACKEND_ROOT = PROJECT_ROOT / "backend"
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from app.core.env_validator import (  # noqa: E402
    REQUIRED_ENV_KEYS,
    parse_env_file,
    validate_environment,
)


class TestPhase2ProjectSetup(unittest.TestCase):
    """Verify folder layout, manifests, Docker dev stack, and environment validation rules."""

    def test_required_directory_structure_exists(self) -> None:
        expected_dirs = [
            PROJECT_ROOT / "backend" / "app" / "api",
            PROJECT_ROOT / "backend" / "app" / "core",
            PROJECT_ROOT / "backend" / "app" / "db",
            PROJECT_ROOT / "backend" / "app" / "models",
            PROJECT_ROOT / "backend" / "app" / "schemas",
            PROJECT_ROOT / "backend" / "app" / "services",
            PROJECT_ROOT / "backend" / "app" / "agents",
            PROJECT_ROOT / "backend" / "app" / "workers",
            PROJECT_ROOT / "backend" / "tests",
            PROJECT_ROOT / "database" / "init",
            PROJECT_ROOT / "frontend",
            PROJECT_ROOT / "docs",
        ]
        for directory in expected_dirs:
            self.assertTrue(directory.is_dir(), f"Expected directory missing: {directory}")

    def test_env_example_has_all_required_keys_and_valid_template_structure(self) -> None:
        env_path = PROJECT_ROOT / ".env.example"
        self.assertTrue(env_path.is_file(), ".env.example file is missing")

        parsed = parse_env_file(env_path)
        for key in REQUIRED_ENV_KEYS:
            self.assertIn(key, parsed, f"Missing key in .env.example: {key}")

        # Template mode allows CHANGE_ME placeholders while checking structure & invariants
        template_report = validate_environment(parsed, allow_placeholders=True)
        self.assertTrue(
            template_report.is_valid,
            f".env.example failed template validation: {template_report.errors}",
        )
        # Strict runtime mode MUST reject CHANGE_ME placeholders
        strict_report = validate_environment(parsed, allow_placeholders=False)
        self.assertFalse(strict_report.is_valid)
        self.assertTrue(any("CHANGE_ME" in err for err in strict_report.errors))

    def test_validator_accepts_production_ready_environment(self) -> None:
        env = parse_env_file(PROJECT_ROOT / ".env.example")
        env["POSTGRES_ADMIN_PASSWORD"] = "Adm1n_S3cur3_Pass_9988776655443322"
        env["POSTGRES_APP_PASSWORD"] = "AppUs3r_S3cur3_Pass_11223344556677"
        env["REDIS_PASSWORD"] = "R3d1s_S3cur3_Pass_8877665544332211"
        env["JWT_SECRET_KEY"] = "xK9mP2vQ7nR4tW8yB5cF1hJ6kL3zN0pS9uV2wX4yZ6a"
        env["DATABASE_ADMIN_URL"] = (
            "postgresql+asyncpg://postgres_admin:Adm1n_S3cur3_Pass_9988776655443322"
            "@localhost:5432/enterprise_rag"
        )
        env["DATABASE_APP_URL"] = (
            "postgresql+asyncpg://rag_app_user:AppUs3r_S3cur3_Pass_11223344556677"
            "@localhost:5432/enterprise_rag"
        )
        env["REDIS_URL"] = "redis://:R3d1s_S3cur3_Pass_8877665544332211@localhost:6379/0"

        report = validate_environment(env, allow_placeholders=False)
        self.assertTrue(report.is_valid, f"Unexpected validation errors: {report.errors}")
        self.assertEqual(report.warnings, ())

    def test_validator_rejects_superuser_as_app_user(self) -> None:
        env = parse_env_file(PROJECT_ROOT / ".env.example")
        env["POSTGRES_APP_USER"] = env["POSTGRES_ADMIN_USER"]
        report = validate_environment(env, allow_placeholders=True)
        self.assertFalse(report.is_valid)
        self.assertTrue(any("RLS" in err for err in report.errors))

    def test_validator_rejects_weak_jwt_secret_and_invalid_nli_threshold(self) -> None:
        env = parse_env_file(PROJECT_ROOT / ".env.example")
        env["JWT_SECRET_KEY"] = "too_short_secret"
        env["MIN_FAITHFULNESS_SCORE"] = "1.45"
        report = validate_environment(env, allow_placeholders=True)
        self.assertFalse(report.is_valid)
        self.assertTrue(any("JWT_SECRET_KEY" in err for err in report.errors))
        self.assertTrue(any("MIN_FAITHFULNESS_SCORE" in err for err in report.errors))

    def test_docker_compose_defines_pgvector_redis_and_ollama(self) -> None:
        compose_text = (PROJECT_ROOT / "docker-compose.dev.yml").read_text(encoding="utf-8")
        self.assertIn("pgvector/pgvector:pg16", compose_text)
        self.assertIn("redis:7-alpine", compose_text)
        self.assertIn("ollama/ollama:latest", compose_text)
        self.assertIn("./database/init:/docker-entrypoint-initdb.d:ro", compose_text)
        init_sql = (PROJECT_ROOT / "database" / "init" / "01_enable_extensions.sql").read_text(
            encoding="utf-8"
        )
        self.assertIn("CREATE EXTENSION IF NOT EXISTS vector;", init_sql)

    def test_frontend_package_json_is_valid_json_with_next_and_typescript(self) -> None:
        pkg = json.loads((PROJECT_ROOT / "frontend" / "package.json").read_text(encoding="utf-8"))
        self.assertIn("next", pkg["dependencies"])
        self.assertIn("react", pkg["dependencies"])
        self.assertIn("typescript", pkg["devDependencies"])
        self.assertIn("tailwindcss", pkg["devDependencies"])


if __name__ == "__main__":
    unittest.main()
