"""Sliding-window rate limiter supporting both Redis (production) and in-memory (tests)."""

from __future__ import annotations

import math
import time
from collections import deque
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class RateLimitDecision:
    """Outcome of a rate-limit evaluation for a single request key."""

    allowed: bool
    limit: int
    remaining: int
    retry_after_seconds: int


class InMemorySlidingWindowLimiter:
    """Deterministic sliding-window rate limiter for local unit testing or fallback."""

    def __init__(self) -> None:
        self._buckets: dict[str, deque[float]] = {}

    def check(
        self,
        key: str,
        *,
        limit: int,
        window_seconds: int = 60,
        now: float | None = None,
    ) -> RateLimitDecision:
        if limit <= 0 or window_seconds <= 0:
            raise ValueError("limit and window_seconds must be positive integers.")

        current_ts = time.monotonic() if now is None else now
        cutoff = current_ts - window_seconds
        timestamps = self._buckets.setdefault(key, deque())

        while timestamps and timestamps[0] <= cutoff:
            timestamps.popleft()

        if len(timestamps) >= limit:
            oldest = timestamps[0]
            retry_after = max(1, math.ceil((oldest + window_seconds) - current_ts))
            return RateLimitDecision(
                allowed=False,
                limit=limit,
                remaining=0,
                retry_after_seconds=retry_after,
            )

        timestamps.append(current_ts)
        return RateLimitDecision(
            allowed=True,
            limit=limit,
            remaining=max(0, limit - len(timestamps)),
            retry_after_seconds=0,
        )


# Atomic Redis Lua script for sliding-window rate limiting using sorted sets (ZSET).
REDIS_SLIDING_WINDOW_LUA = """
local key = KEYS[1]
local now_ms = tonumber(ARGV[1])
local window_ms = tonumber(ARGV[2])
local limit = tonumber(ARGV[3])
local member = ARGV[4]

redis.call('ZREMRANGEBYSCORE', key, 0, now_ms - window_ms)
local current_count = redis.call('ZCARD', key)

if current_count >= limit then
    local oldest = redis.call('ZRANGE', key, 0, 0, 'WITHSCORES')
    local retry_ms = window_ms
    if oldest[2] then
        retry_ms = math.max(1000, (tonumber(oldest[2]) + window_ms) - now_ms)
    end
    return {0, 0, math.ceil(retry_ms / 1000)}
end

redis.call('ZADD', key, now_ms, member)
redis.call('PEXPIRE', key, window_ms)
local remaining = math.max(0, limit - (current_count + 1))
return {1, remaining, 0}
"""


class RedisSlidingWindowLimiter:
    """Distributed atomic Redis sliding-window rate limiter."""

    def __init__(self, redis_client: Any) -> None:
        self._redis = redis_client

    async def check(
        self,
        key: str,
        *,
        limit: int,
        window_seconds: int = 60,
        request_id: str = "",
    ) -> RateLimitDecision:
        now_ms = int(time.time() * 1000)
        window_ms = window_seconds * 1000
        member = f"{now_ms}:{request_id or time.monotonic_ns()}"

        result = await self._redis.eval(
            REDIS_SLIDING_WINDOW_LUA,
            1,
            f"ratelimit:{key}",
            now_ms,
            window_ms,
            limit,
            member,
        )
        allowed = bool(int(result[0]))
        remaining = int(result[1])
        retry_after = int(result[2])
        return RateLimitDecision(
            allowed=allowed,
            limit=limit,
            remaining=remaining,
            retry_after_seconds=retry_after,
        )
