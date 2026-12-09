"""Phase 4 Automated Tests: FastAPI Foundation, Parameterized RLS Context, Rate Limiter & Error Envelopes."""

from __future__ import annotations

import ast
import asyncio
import sys
import unittest
import uuid
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[2]
BACKEND_ROOT = PROJECT_ROOT / "backend"
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from app.core.exceptions import (  # noqa: E402
    AuthenticationError,
    AuthorizationError,
    ConflictError,
    NotFoundError,
    RateLimitError,
    format_error_envelope,
)
from app.core.middleware import SECURITY_HEADERS, apply_security_headers  # noqa: E402
from app.core.rate_limit import (  # noqa: E402
    REDIS_SLIDING_WINDOW_LUA,
    InMemorySlidingWindowLimiter,
    RedisSlidingWindowLimiter,
)
from app.db.rls import RLS_SET_CONFIG_SQL, TenantRLSContext, apply_rls_context  # noqa: E402


class _FakeAsyncSession:
    """Minimal async session double capturing executed SQL statement and bind parameters."""

    def __init__(self) -> None:
        self.calls: list[tuple[Any, dict[str, str]]] = []

    async def execute(self, stmt: Any, params: dict[str, str]) -> None:
        self.calls.append((stmt, params))


class _FakeAsyncRedis:
    """Minimal async Redis double capturing Lua eval arguments."""

    def __init__(self, lua_response: list[int]) -> None:
        self.lua_response = lua_response
        self.calls: list[tuple[Any, ...]] = []

    async def eval(self, *args: Any) -> list[int]:
        self.calls.append(args)
        return self.lua_response


class TestPhase4Foundation(unittest.TestCase):
    """Verify Phase 4 runtime security primitives, rate limiting, and FastAPI wiring."""

    def test_rls_context_rejects_sql_injection_strings_and_empty_roles(self) -> None:
        valid_uuid = uuid.uuid4()
        with self.assertRaises(TypeError):
            TenantRLSContext(
                org_id="00000000-0000-0000-0000-000000000000' OR '1'='1",  # type: ignore[arg-type]
                user_id=valid_uuid,
                role_ids=(valid_uuid,),
            )

        with self.assertRaises(ValueError):
            TenantRLSContext(org_id=valid_uuid, user_id=valid_uuid, role_ids=())

    def test_apply_rls_context_executes_parameterized_transaction_local_set_config(self) -> None:
        org_id = uuid.uuid4()
        user_id = uuid.uuid4()
        role_a = uuid.uuid4()
        role_b = uuid.uuid4()

        ctx = TenantRLSContext(
            org_id=org_id,
            user_id=user_id,
            role_ids=(role_a, role_b),
            is_org_admin=False,
        )
        fake_session = _FakeAsyncSession()
        asyncio.run(apply_rls_context(fake_session, ctx))

        self.assertEqual(len(fake_session.calls), 1)
        stmt, params = fake_session.calls[0]
        sql_str = str(stmt)
        # Ensure set_config uses is_local=true and bind parameters (no raw UUID interpolation)
        self.assertIn("set_config('app.current_org_id', :org_id, true)", sql_str)
        self.assertIn("set_config('app.current_role_ids', :role_ids, true)", sql_str)
        self.assertNotIn(str(org_id), sql_str)
        self.assertEqual(params["org_id"], str(org_id))
        self.assertEqual(params["user_id"], str(user_id))
        self.assertEqual(params["role_ids"], f"{role_a},{role_b}")
        self.assertEqual(params["is_org_admin"], "false")

    def test_in_memory_sliding_window_rate_limiter_enforces_and_recovers(self) -> None:
        limiter = InMemorySlidingWindowLimiter()
        key_a = "auth:10.0.0.1"
        key_b = "auth:10.0.0.2"

        # Requests 1..3 allowed at t=100
        d1 = limiter.check(key_a, limit=3, window_seconds=60, now=100.0)
        d2 = limiter.check(key_a, limit=3, window_seconds=60, now=105.0)
        d3 = limiter.check(key_a, limit=3, window_seconds=60, now=110.0)
        self.assertTrue(d1.allowed and d2.allowed and d3.allowed)
        self.assertEqual(d3.remaining, 0)

        # Request 4 blocked at t=120 with retry_after = ceil((100+60)-120) = 40s
        d4 = limiter.check(key_a, limit=3, window_seconds=60, now=120.0)
        self.assertFalse(d4.allowed)
        self.assertEqual(d4.retry_after_seconds, 40)

        # Different client key remains isolated and allowed
        other_client = limiter.check(key_b, limit=3, window_seconds=60, now=120.0)
        self.assertTrue(other_client.allowed)

        # Once t > 160, oldest timestamp (100.0) expires and request is allowed again
        recovered = limiter.check(key_a, limit=3, window_seconds=60, now=161.0)
        self.assertTrue(recovered.allowed)

    def test_redis_sliding_window_limiter_invokes_atomic_lua_script(self) -> None:
        fake_redis = _FakeAsyncRedis(lua_response=[1, 9, 0])
        limiter = RedisSlidingWindowLimiter(fake_redis)
        decision = asyncio.run(
            limiter.check("query:org1:user1", limit=10, window_seconds=60, request_id="req-42")
        )

        self.assertTrue(decision.allowed)
        self.assertEqual(decision.remaining, 9)
        self.assertEqual(decision.retry_after_seconds, 0)
        self.assertEqual(len(fake_redis.calls), 1)
        script, numkeys, key, _now_ms, window_ms, limit, member = fake_redis.calls[0]
        self.assertEqual(script, REDIS_SLIDING_WINDOW_LUA)
        self.assertEqual(numkeys, 1)
        self.assertEqual(key, "ratelimit:query:org1:user1")
        self.assertEqual(window_ms, 60_000)
        self.assertEqual(limit, 10)
        self.assertTrue(str(member).endswith(":req-42"))

    def test_exception_hierarchy_and_sanitized_error_envelope(self) -> None:
        self.assertEqual(AuthenticationError("Invalid token").status_code, 401)
        self.assertEqual(AuthorizationError("Forbidden").status_code, 403)
        self.assertEqual(NotFoundError("Missing doc").status_code, 404)
        self.assertEqual(ConflictError("Duplicate SHA-256").status_code, 409)

        rl_err = RateLimitError(retry_after=25)
        self.assertEqual(rl_err.status_code, 429)
        self.assertEqual(rl_err.retry_after, 25)

        envelope = format_error_envelope(
            error_code=rl_err.error_code,
            message=rl_err.message,
            request_id="req-999",
            details=rl_err.details,
        )
        self.assertEqual(envelope["error"]["code"], "rate_limit_exceeded")
        self.assertEqual(envelope["error"]["request_id"], "req-999")
        self.assertEqual(envelope["error"]["details"]["retry_after_seconds"], 25)

    def test_security_headers_applied_with_cache_control_on_api_paths(self) -> None:
        api_headers: dict[str, str] = {}
        apply_security_headers(api_headers, path="/api/v1/health/ready")
        for header_name, expected_val in SECURITY_HEADERS.items():
            self.assertEqual(api_headers[header_name], expected_val)
        self.assertEqual(api_headers["Cache-Control"], "no-store")

        docs_headers: dict[str, str] = {}
        apply_security_headers(docs_headers, path="/docs")
        self.assertEqual(docs_headers["X-Frame-Options"], "DENY")
        self.assertNotIn("Cache-Control", docs_headers)

    def test_all_phase4_modules_parse_cleanly_and_check_rls_in_readiness(self) -> None:
        phase4_files = (
            BACKEND_ROOT / "app" / "core" / "config.py",
            BACKEND_ROOT / "app" / "core" / "exceptions.py",
            BACKEND_ROOT / "app" / "core" / "rate_limit.py",
            BACKEND_ROOT / "app" / "core" / "redis_client.py",
            BACKEND_ROOT / "app" / "core" / "middleware.py",
            BACKEND_ROOT / "app" / "db" / "rls.py",
            BACKEND_ROOT / "app" / "db" / "session.py",
            BACKEND_ROOT / "app" / "schemas" / "common.py",
            BACKEND_ROOT / "app" / "api" / "v1" / "health.py",
            BACKEND_ROOT / "app" / "api" / "v1" / "router.py",
            BACKEND_ROOT / "app" / "main.py",
        )
        for py_file in phase4_files:
            self.assertTrue(py_file.is_file(), f"Missing Phase 4 file: {py_file}")
            ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))

        session_src = (BACKEND_ROOT / "app" / "db" / "session.py").read_text(encoding="utf-8")
        self.assertIn("rolbypassrls", session_src)
        health_src = (BACKEND_ROOT / "app" / "api" / "v1" / "health.py").read_text(encoding="utf-8")
        self.assertIn('"/live"', health_src)
        self.assertIn('"/ready"', health_src)
        self.assertIn("rls_enforced", health_src)
        self.assertIn("set_config('app.is_org_admin', :is_org_admin, true)", RLS_SET_CONFIG_SQL)


if __name__ == "__main__":
    unittest.main()
