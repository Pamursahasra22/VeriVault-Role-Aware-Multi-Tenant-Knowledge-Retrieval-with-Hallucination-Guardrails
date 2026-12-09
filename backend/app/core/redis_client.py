"""Async Redis connection pool lifecycle and health checks."""

from __future__ import annotations

from typing import Any

from redis.asyncio import Redis

_redis_client: Redis | None = None


async def init_redis(redis_url: str) -> Redis:
    """Create and store the shared async Redis client."""
    global _redis_client
    _redis_client = Redis.from_url(
        redis_url,
        encoding="utf-8",
        decode_responses=True,
        socket_connect_timeout=3,
        socket_timeout=3,
        health_check_interval=30,
    )
    return _redis_client


async def close_redis() -> None:
    """Gracefully close the shared async Redis client on shutdown."""
    global _redis_client
    if _redis_client is not None:
        await _redis_client.aclose()
        _redis_client = None


def get_redis() -> Redis:
    """Return active Redis client or raise if uninitialized."""
    if _redis_client is None:
        raise RuntimeError("Redis client is not initialized.")
    return _redis_client


async def ping_redis(client: Any | None = None) -> bool:
    """Return True if Redis responds to PING, False otherwise."""
    target = client or _redis_client
    if target is None:
        return False
    try:
        return bool(await target.ping())
    except Exception:
        return False
