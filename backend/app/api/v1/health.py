"""Liveness and Readiness endpoints verifying PostgreSQL, RLS role safety, Redis, and Ollama."""

from __future__ import annotations

import httpx
from fastapi import APIRouter, Depends, Response, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings, get_settings
from app.core.redis_client import ping_redis
from app.db.session import check_database_and_rls_status, get_db_session
from app.schemas.common import ComponentHealth, LivenessResponse, ReadinessResponse

router = APIRouter(prefix="/health", tags=["Health"])


@router.get("/live", response_model=LivenessResponse)
async def liveness(settings: Settings = Depends(get_settings)) -> LivenessResponse:
    """Fast process liveness check without external I/O."""
    return LivenessResponse(
        status="ok",
        service=settings.app_name,
        environment=settings.app_env,
    )


async def _check_ollama(base_url: str) -> ComponentHealth:
    """Check whether the local Ollama LLM service is reachable."""
    try:
        async with httpx.AsyncClient(timeout=2.5) as client:
            resp = await client.get(f"{base_url.rstrip('/')}/api/tags")
            if resp.status_code == 200:
                models = [m.get("name", "") for m in resp.json().get("models", [])]
                return ComponentHealth(
                    status="healthy",
                    details={"reachable": True, "installed_models_count": len(models)},
                )
            return ComponentHealth(
                status="degraded",
                details={"reachable": False, "http_status": resp.status_code},
            )
    except Exception:
        return ComponentHealth(
            status="degraded",
            details={"reachable": False},
        )


@router.get("/ready", response_model=ReadinessResponse)
async def readiness(
    response: Response,
    session: AsyncSession = Depends(get_db_session),
    settings: Settings = Depends(get_settings),
) -> ReadinessResponse:
    """Deep readiness probe checking PostgreSQL + RLS enforcement, Redis, and Ollama."""
    components: dict[str, ComponentHealth] = {}
    core_ok = True

    # 1. PostgreSQL connectivity + non-bypass RLS role check
    try:
        db_info = await check_database_and_rls_status(session)
        if db_info["rls_enforced"]:
            components["postgres"] = ComponentHealth(status="healthy", details=db_info)
        else:
            core_ok = False
            components["postgres"] = ComponentHealth(
                status="unhealthy",
                details={**db_info, "reason": "Active DB role can bypass RLS"},
            )
    except Exception:
        core_ok = False
        components["postgres"] = ComponentHealth(
            status="unhealthy",
            details={"connected": False},
        )

    # 2. Redis connectivity
    redis_ok = await ping_redis()
    if redis_ok:
        components["redis"] = ComponentHealth(status="healthy", details={"connected": True})
    else:
        core_ok = False
        components["redis"] = ComponentHealth(status="unhealthy", details={"connected": False})

    # 3. Ollama LLM runtime (non-blocking degraded check so core API health stays distinct)
    ollama_health = await _check_ollama(settings.ollama_base_url)
    components["ollama"] = ollama_health

    if not core_ok:
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
        overall = "not_ready"
    elif ollama_health.status != "healthy":
        overall = "degraded"
    else:
        overall = "ready"

    return ReadinessResponse(
        status=overall,
        service=settings.app_name,
        components=components,
    )
