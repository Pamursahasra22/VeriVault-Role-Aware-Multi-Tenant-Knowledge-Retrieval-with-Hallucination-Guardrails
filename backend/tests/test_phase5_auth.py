"""Phase 5 Automated Tests: Password Hashing, JWT Security, Refresh Token Rotation & Replay Detection."""

from __future__ import annotations

import ast
import asyncio
import base64
import json
import sys
import unittest
import uuid
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
BACKEND_ROOT = PROJECT_ROOT / "backend"
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from app.core.exceptions import AuthenticationError  # noqa: E402
from app.core.jwt_tokens import (  # noqa: E402
    create_access_token,
    create_refresh_token,
    decode_access_token,
    decode_refresh_token,
)
from app.core.security import (  # noqa: E402
    hash_password,
    normalize_org_slug,
    validate_password_strength,
    verify_password,
)
from app.services.role_templates import (  # noqa: E402
    ALL_PERMISSION_CODES,
    DEFAULT_ORGANIZATION_ROLES,
)
from app.services.token_store import InMemoryRefreshTokenStore  # noqa: E402

TEST_SECRET = "S3ntinelRAG_Test_Secret_Key_Must_Be_At_Least_32_Bytes_Long!"


class TestPhase5Authentication(unittest.TestCase):
    """Verify cryptographic auth primitives, JWT attack defenses, rotation/replay detection, and roles."""

    def test_password_policy_and_memory_hard_hashing_roundtrip(self) -> None:
        ok_weak, errs = validate_password_strength("weakpass")
        self.assertFalse(ok_weak)
        self.assertGreaterEqual(len(errs), 3)

        strong = "Enterprise#Pass2026!"
        ok_strong, errs_strong = validate_password_strength(strong)
        self.assertTrue(ok_strong, f"Strong password rejected: {errs_strong}")

        hashed_1 = hash_password(strong)
        hashed_2 = hash_password(strong)
        # Unique per-password salt must produce distinct digests
        self.assertNotEqual(hashed_1, hashed_2)
        self.assertTrue(verify_password(strong, hashed_1))
        self.assertFalse(verify_password("Wrong#Pass2026!", hashed_1))

    def test_org_slug_normalization_rejects_invalid_slugs(self) -> None:
        self.assertEqual(normalize_org_slug("  Acme-Corp-01 "), "acme-corp-01")
        for bad in ("a", "-leading", "trailing-", "bad slug", "UPPER_UNDER", "sql';--"):
            with self.assertRaises(ValueError):
                normalize_org_slug(bad)

    def test_jwt_access_token_roundtrip_and_type_isolation(self) -> None:
        user_id = uuid.uuid4()
        org_id = uuid.uuid4()
        role_id = uuid.uuid4()
        now = 1_800_000_000

        token, ttl = create_access_token(
            user_id=user_id,
            org_id=org_id,
            role_id=role_id,
            role_name="Engineering",
            is_org_admin=False,
            token_version=2,
            secret=TEST_SECRET,
            expire_minutes=15,
            now=now,
        )
        self.assertEqual(ttl, 900)

        claims = decode_access_token(token, secret=TEST_SECRET, now=now + 10)
        self.assertEqual(claims.user_id, user_id)
        self.assertEqual(claims.org_id, org_id)
        self.assertEqual(claims.role_id, role_id)
        self.assertEqual(claims.role_name, "Engineering")
        self.assertFalse(claims.is_org_admin)
        self.assertEqual(claims.token_version, 2)

        # Access token must NEVER be accepted as a refresh token
        with self.assertRaises(AuthenticationError):
            decode_refresh_token(token, secret=TEST_SECRET, now=now + 10)

    def test_jwt_rejects_expired_tampered_wrong_secret_and_alg_none_tokens(self) -> None:
        user_id = uuid.uuid4()
        org_id = uuid.uuid4()
        role_id = uuid.uuid4()
        now = 1_800_000_000

        token, _ = create_access_token(
            user_id=user_id,
            org_id=org_id,
            role_id=role_id,
            role_name="HR",
            is_org_admin=False,
            token_version=1,
            secret=TEST_SECRET,
            expire_minutes=15,
            now=now,
        )

        # 1. Expired token rejected
        with self.assertRaises(AuthenticationError):
            decode_access_token(token, secret=TEST_SECRET, now=now + 901)

        # 2. Wrong secret rejected
        with self.assertRaises(AuthenticationError):
            decode_access_token(
                token, secret="Different_Secret_Key_With_Enough_Length_32_Bytes!!", now=now + 5
            )

        # 3. Payload tampering rejected (escalating is_admin -> True)
        h_b64, p_b64, s_b64 = token.split(".")
        pad = "=" * (-len(p_b64) % 4)
        payload = json.loads(base64.urlsafe_b64decode(p_b64 + pad))
        payload["is_admin"] = True
        tampered_p = base64.urlsafe_b64encode(
            json.dumps(payload, separators=(",", ":")).encode("utf-8")
        ).rstrip(b"=").decode("ascii")
        tampered_token = f"{h_b64}.{tampered_p}.{s_b64}"
        with self.assertRaises(AuthenticationError):
            decode_access_token(tampered_token, secret=TEST_SECRET, now=now + 5)

        # 4. Classic alg=none attack rejected
        none_header = base64.urlsafe_b64encode(
            json.dumps({"alg": "none", "typ": "JWT"}).encode("utf-8")
        ).rstrip(b"=").decode("ascii")
        alg_none_token = f"{none_header}.{tampered_p}."
        with self.assertRaises(AuthenticationError):
            decode_access_token(alg_none_token, secret=TEST_SECRET, now=now + 5)

    def test_refresh_token_rotation_and_replay_attack_revokes_entire_family(self) -> None:
        async def _scenario() -> None:
            store = InMemoryRefreshTokenStore()
            user_id = uuid.uuid4()
            org_id = uuid.uuid4()

            # Initial login registers refresh token R1 in family F1
            _, jti_1, family_id, ttl = create_refresh_token(
                user_id=user_id, org_id=org_id, token_version=1, secret=TEST_SECRET
            )
            await store.register_family(family_id, jti_1, ttl)

            # Legitimate refresh rotates R1 -> R2
            _, jti_2, _, _ = create_refresh_token(
                user_id=user_id,
                org_id=org_id,
                token_version=1,
                secret=TEST_SECRET,
                family_id=family_id,
            )
            res_1 = await store.rotate(family_id, jti_1, jti_2, ttl)
            self.assertTrue(res_1.valid)
            self.assertFalse(res_1.reuse_detected)

            # Attacker replays stolen R1 -> MUST detect reuse AND revoke entire family F1!
            _, jti_attacker, _, _ = create_refresh_token(
                user_id=user_id,
                org_id=org_id,
                token_version=1,
                secret=TEST_SECRET,
                family_id=family_id,
            )
            res_replay = await store.rotate(family_id, jti_1, jti_attacker, ttl)
            self.assertFalse(res_replay.valid)
            self.assertTrue(res_replay.reuse_detected)

            # Even legitimate user's R2 is now invalidated because the family was compromised
            _, jti_3, _, _ = create_refresh_token(
                user_id=user_id,
                org_id=org_id,
                token_version=1,
                secret=TEST_SECRET,
                family_id=family_id,
            )
            res_after_breach = await store.rotate(family_id, jti_2, jti_3, ttl)
            self.assertFalse(res_after_breach.valid)

        asyncio.run(_scenario())

    def test_six_default_enterprise_roles_have_valid_permissions(self) -> None:
        names = [r.name for r in DEFAULT_ORGANIZATION_ROLES]
        self.assertEqual(
            names,
            [
                "Super Admin",
                "Organization Admin",
                "HR",
                "Finance",
                "Engineering",
                "General Employee",
            ],
        )
        valid_perms = set(ALL_PERMISSION_CODES)
        for role in DEFAULT_ORGANIZATION_ROLES:
            self.assertTrue(set(role.permission_codes).issubset(valid_perms))
            if role.name in {"Super Admin", "Organization Admin"}:
                self.assertTrue(role.is_admin_role)
            else:
                self.assertFalse(role.is_admin_role)
                self.assertNotIn("audit:read", role.permission_codes)
                self.assertNotIn("role:manage", role.permission_codes)

    def test_all_phase5_modules_parse_cleanly_and_mount_auth_router(self) -> None:
        phase5_files = (
            BACKEND_ROOT / "app" / "core" / "security.py",
            BACKEND_ROOT / "app" / "core" / "jwt_tokens.py",
            BACKEND_ROOT / "app" / "services" / "token_store.py",
            BACKEND_ROOT / "app" / "services" / "role_templates.py",
            BACKEND_ROOT / "app" / "schemas" / "auth.py",
            BACKEND_ROOT / "app" / "services" / "auth_service.py",
            BACKEND_ROOT / "app" / "api" / "dependencies.py",
            BACKEND_ROOT / "app" / "api" / "v1" / "auth.py",
            BACKEND_ROOT / "app" / "api" / "v1" / "router.py",
        )
        for py_file in phase5_files:
            self.assertTrue(py_file.is_file(), f"Missing Phase 5 file: {py_file}")
            ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))

        router_src = (BACKEND_ROOT / "app" / "api" / "v1" / "router.py").read_text(encoding="utf-8")
        self.assertIn("api_router.include_router(auth.router)", router_src)


if __name__ == "__main__":
    unittest.main()
