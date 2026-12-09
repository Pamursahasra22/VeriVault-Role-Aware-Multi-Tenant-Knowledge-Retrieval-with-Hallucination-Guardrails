"""Typed application settings loaded from environment variables and project .env."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

PROJECT_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_ENV_FILE = PROJECT_ROOT / ".env"


class Settings(BaseSettings):
    """Central validated runtime configuration for the FastAPI backend."""

    model_config = SettingsConfigDict(
        env_file=str(DEFAULT_ENV_FILE),
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # Application
    app_name: str = "SentinelRAG Enterprise"
    app_env: Literal["development", "staging", "production"] = "development"
    app_debug: bool = False
    backend_host: str = "0.0.0.0"
    backend_port: int = 8000
    cors_origins: str = "http://localhost:3000"

    # PostgreSQL + pgvector
    postgres_host: str = "localhost"
    postgres_port: int = 5432
    postgres_db: str = "enterprise_rag"
    postgres_admin_user: str = "postgres_admin"
    postgres_admin_password: str = ""
    postgres_app_user: str = "rag_app_user"
    postgres_app_password: str = ""
    database_admin_url: str
    database_app_url: str
    db_pool_size: int = Field(default=10, ge=1, le=100)
    db_max_overflow: int = Field(default=20, ge=0, le=100)

    # Redis
    redis_url: str

    # Security & JWT
    jwt_secret_key: str = Field(min_length=32)
    jwt_algorithm: Literal["HS256", "HS384", "HS512"] = "HS256"
    access_token_expire_minutes: int = Field(default=15, ge=1, le=1440)
    refresh_token_expire_days: int = Field(default=7, ge=1, le=90)
    rate_limit_auth_per_minute: int = Field(default=10, ge=1)
    rate_limit_query_per_minute: int = Field(default=30, ge=1)

    # Document Upload & Storage
    upload_storage_dir: str = "./storage/uploads"
    max_upload_file_size_mb: int = Field(default=25, ge=1, le=200)
    allowed_upload_extensions: str = ".pdf,.docx,.txt,.csv"
    chunk_size_tokens: int = Field(default=450, ge=100, le=2000)
    chunk_overlap_tokens: int = Field(default=75, ge=0, le=500)

    # AI / ML Local Models
    embedding_model_name: str = "BAAI/bge-small-en-v1.5"
    embedding_dimension: int = Field(default=384, ge=64, le=4096)
    ollama_base_url: str = "http://localhost:11434"
    llm_model_name: str = "qwen2.5:3b"
    llm_temperature: float = Field(default=0.1, ge=0.0, le=1.0)
    llm_max_tokens: int = Field(default=1024, ge=64, le=8192)
    llm_timeout_seconds: int = Field(default=60, ge=5, le=300)
    nli_model_name: str = "MoritzLaurer/DeBERTa-v3-small-mnli-fever-docnli-ling-2c"
    nli_device: Literal["auto", "cpu", "cuda", "mps"] = "auto"

    # Hallucination Guardrails
    min_retrieval_similarity: float = Field(default=0.35, ge=0.0, le=1.0)
    top_k_retrieval: int = Field(default=6, ge=1, le=30)
    min_faithfulness_score: float = Field(default=0.85, ge=0.0, le=1.0)
    max_contradiction_probability: float = Field(default=0.50, ge=0.0, le=1.0)
    min_entailment_probability: float = Field(default=0.60, ge=0.0, le=1.0)
    max_regeneration_attempts: int = Field(default=2, ge=0, le=5)

    @property
    def cors_origins_list(self) -> list[str]:
        return [origin.strip() for origin in self.cors_origins.split(",") if origin.strip()]

    @property
    def allowed_extensions_set(self) -> set[str]:
        return {
            ext.strip().lower()
            for ext in self.allowed_upload_extensions.split(",")
            if ext.strip()
        }

    @property
    def max_upload_file_size_bytes(self) -> int:
        return self.max_upload_file_size_mb * 1024 * 1024

    @model_validator(mode="after")
    def enforce_security_invariants(self) -> Settings:
        if self.postgres_app_user == self.postgres_admin_user:
            raise ValueError(
                "POSTGRES_APP_USER must differ from POSTGRES_ADMIN_USER to enforce PostgreSQL RLS."
            )
        if self.chunk_overlap_tokens >= self.chunk_size_tokens:
            raise ValueError("CHUNK_OVERLAP_TOKENS must be smaller than CHUNK_SIZE_TOKENS.")
        if self.app_env == "production" and "CHANGE_ME" in self.jwt_secret_key:
            raise ValueError("Production deployment cannot use a CHANGE_ME JWT secret.")
        return self


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached singleton Settings instance."""
    return Settings()  # type: ignore[call-arg]
