"""Async Redis background ingestion worker consuming document jobs and indexing into pgvector.

Run locally with:
    python -m app.workers.ingestion_worker
"""

from __future__ import annotations

import asyncio
import json
import logging
import signal
import uuid
from dataclasses import dataclass

from app.core.config import get_settings
from app.core.redis_client import close_redis, init_redis
from app.db.session import dispose_db_engines, get_app_session_factory, init_db_engines
from app.services.document_service import INGESTION_QUEUE_KEY
from app.services.embedding_service import get_embedding_service
from app.services.indexing_service import DocumentIndexingService
from app.services.storage_service import LocalTenantStorageService

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
)
logger = logging.getLogger("sentinelrag.worker")


@dataclass(frozen=True)
class IngestionJob:
    document_id: uuid.UUID
    organization_id: uuid.UUID
    uploaded_by: uuid.UUID | None


def parse_ingestion_job(raw_payload: str) -> IngestionJob:
    """Strictly validate queued JSON job payload before triggering worker processing."""
    data = json.loads(raw_payload)
    if not isinstance(data, dict):
        raise ValueError("Ingestion job payload must be a JSON object.")
    doc_id = uuid.UUID(str(data["document_id"]))
    org_id = uuid.UUID(str(data["organization_id"]))
    raw_user = data.get("uploaded_by")
    uploaded_by = uuid.UUID(str(raw_user)) if raw_user else None
    return IngestionJob(document_id=doc_id, organization_id=org_id, uploaded_by=uploaded_by)


async def run_worker_loop() -> None:
    """Connect to PostgreSQL (rag_app_user) and Redis, and consume ingestion jobs until signaled."""
    settings = get_settings()
    init_db_engines(settings)
    redis_client = await init_redis(settings.redis_url)

    storage = LocalTenantStorageService(settings.upload_storage_dir)
    embedder = get_embedding_service(settings)
    indexer = DocumentIndexingService(
        settings=settings,
        session_factory=get_app_session_factory(),
        storage=storage,
        embedder=embedder,
    )

    stop_event = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop_event.set)
        except NotImplementedError:
            pass  # Windows event loop fallback

    logger.info(
        "ingestion_worker_started queue=%s model=%s dim=%d",
        INGESTION_QUEUE_KEY,
        embedder.model_name,
        embedder.dimension,
    )

    try:
        while not stop_event.is_set():
            item = await redis_client.blpop(INGESTION_QUEUE_KEY, timeout=2)
            if not item:
                continue
            _queue_name, raw_payload = item
            try:
                job = parse_ingestion_job(raw_payload)
            except Exception as exc:
                logger.error("invalid_ingestion_job_payload error=%s", exc)
                continue

            summary = await indexer.index_document(
                organization_id=job.organization_id,
                document_id=job.document_id,
                uploaded_by=job.uploaded_by,
            )
            logger.info(
                "ingestion_job_completed document_id=%s status=%s chunks=%d elapsed_ms=%d",
                summary.document_id,
                summary.status,
                summary.chunk_count,
                summary.elapsed_ms,
            )
    finally:
        await close_redis()
        await dispose_db_engines()
        logger.info("ingestion_worker_stopped")


if __name__ == "__main__":
    asyncio.run(run_worker_loop())
