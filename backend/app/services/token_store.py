"""Refresh token family store supporting rotation, revocation, and reuse-attack detection."""

from __future__ import annotations

import hmac
from dataclasses import dataclass
from typing import Any, Protocol

from app.core.security import sha256_hex


@dataclass(frozen=True)
class RotationResult:
    """Outcome of validating and rotating a refresh token JTI within its token family."""

    valid: bool
    reuse_detected: bool = False
    reason: str = ""


class RefreshTokenStoreProtocol(Protocol):
    async def register_family(self, family_id: str, jti: str, ttl_seconds: int) -> None: ...
    async def rotate(
        self, family_id: str, presented_jti: str, next_jti: str, ttl_seconds: int
    ) -> RotationResult: ...
    async def revoke_family(self, family_id: str) -> None: ...


class RedisRefreshTokenStore:
    """Redis-backed refresh token family store storing only SHA-256 hashes of JTIs."""

    def __init__(self, redis_client: Any) -> None:
        self._redis = redis_client

    @staticmethod
    def _family_key(family_id: str) -> str:
        return f"auth:rt:family:{family_id}"

    @staticmethod
    def _used_key(jti_hash: str) -> str:
        return f"auth:rt:used:{jti_hash}"

    async def register_family(self, family_id: str, jti: str, ttl_seconds: int) -> None:
        jti_hash = sha256_hex(jti)
        await self._redis.set(self._family_key(family_id), jti_hash, ex=ttl_seconds)

    async def rotate(
        self,
        family_id: str,
        presented_jti: str,
        next_jti: str,
        ttl_seconds: int,
    ) -> RotationResult:
        presented_hash = sha256_hex(presented_jti)
        family_key = self._family_key(family_id)
        used_key = self._used_key(presented_hash)

        # 1. Detect replay of a previously rotated refresh token (token theft indicator)
        if await self._redis.exists(used_key):
            await self.revoke_family(family_id)
            return RotationResult(
                valid=False,
                reuse_detected=True,
                reason="Previously rotated refresh token reused; entire token family revoked.",
            )

        # 2. Verify presented token matches the single active JTI for this family
        active_hash = await self._redis.get(family_key)
        if not active_hash or not hmac.compare_digest(str(active_hash), presented_hash):
            return RotationResult(
                valid=False,
                reuse_detected=False,
                reason="Refresh token session is invalid or revoked.",
            )

        # 3. Atomically mark old token as used and advance the family to next_jti
        next_hash = sha256_hex(next_jti)
        pipe = self._redis.pipeline()
        pipe.set(used_key, family_id, ex=ttl_seconds)
        pipe.set(family_key, next_hash, ex=ttl_seconds)
        await pipe.execute()
        return RotationResult(valid=True)

    async def revoke_family(self, family_id: str) -> None:
        await self._redis.delete(self._family_key(family_id))


class InMemoryRefreshTokenStore:
    """In-memory implementation of RefreshTokenStoreProtocol for deterministic unit tests."""

    def __init__(self) -> None:
        self._active_families: dict[str, str] = {}
        self._used_hashes: dict[str, str] = {}

    async def register_family(self, family_id: str, jti: str, ttl_seconds: int) -> None:
        _ = ttl_seconds
        self._active_families[family_id] = sha256_hex(jti)

    async def rotate(
        self,
        family_id: str,
        presented_jti: str,
        next_jti: str,
        ttl_seconds: int,
    ) -> RotationResult:
        _ = ttl_seconds
        presented_hash = sha256_hex(presented_jti)

        if presented_hash in self._used_hashes:
            await self.revoke_family(family_id)
            return RotationResult(
                valid=False,
                reuse_detected=True,
                reason="Previously rotated refresh token reused; entire token family revoked.",
            )

        active_hash = self._active_families.get(family_id)
        if not active_hash or not hmac.compare_digest(active_hash, presented_hash):
            return RotationResult(
                valid=False,
                reuse_detected=False,
                reason="Refresh token session is invalid or revoked.",
            )

        self._used_hashes[presented_hash] = family_id
        self._active_families[family_id] = sha256_hex(next_jti)
        return RotationResult(valid=True)

    async def revoke_family(self, family_id: str) -> None:
        self._active_families.pop(family_id, None)
