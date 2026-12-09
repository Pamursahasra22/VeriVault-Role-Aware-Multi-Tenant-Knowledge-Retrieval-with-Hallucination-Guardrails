"""Sentence Transformers embedding service with BGE query prefixing, L2 normalization, and dimension validation."""

from __future__ import annotations

import hashlib
import math
import re
from functools import lru_cache
from typing import TYPE_CHECKING, Protocol, Sequence

if TYPE_CHECKING:
    from app.core.config import Settings

BGE_QUERY_INSTRUCTION = "Represent this sentence for searching relevant passages: "
_WORD_RE = re.compile(r"[a-z0-9]+")


class EmbeddingProviderProtocol(Protocol):
    @property
    def dimension(self) -> int: ...

    @property
    def model_name(self) -> str: ...

    def embed_documents(self, texts: Sequence[str], *, batch_size: int = 32) -> list[list[float]]: ...

    def embed_query(self, query: str) -> list[float]: ...


def l2_normalize(vector: Sequence[float]) -> list[float]:
    """Normalize a vector to unit L2 norm while rejecting NaN, Inf, or zero-magnitude vectors."""
    cleaned: list[float] = []
    sum_sq = 0.0
    for val in vector:
        fval = float(val)
        if not math.isfinite(fval):
            raise ValueError("Embedding vector contains non-finite value (NaN or Inf).")
        cleaned.append(fval)
        sum_sq += fval * fval

    norm = math.sqrt(sum_sq)
    if norm == 0.0:
        raise ValueError("Cannot L2-normalize a zero-magnitude embedding vector.")
    return [v / norm for v in cleaned]


def validate_embedding_vector(vector: Sequence[float], expected_dimension: int) -> list[float]:
    """Validate finite values, exact pgvector dimension, and return unit-normalized float list."""
    if len(vector) != expected_dimension:
        raise ValueError(
            f"Embedding dimension mismatch: expected {expected_dimension}, got {len(vector)}."
        )
    return l2_normalize(vector)


def cosine_similarity(vec_a: Sequence[float], vec_b: Sequence[float]) -> float:
    """Compute cosine similarity between two equal-length vectors."""
    if len(vec_a) != len(vec_b) or not vec_a:
        raise ValueError("Vectors must be non-empty and of equal dimension.")
    dot = sum(a * b for a, b in zip(vec_a, vec_b))
    norm_a = math.sqrt(sum(a * a for a in vec_a))
    norm_b = math.sqrt(sum(b * b for b in vec_b))
    if norm_a == 0.0 or norm_b == 0.0:
        return 0.0
    return max(-1.0, min(1.0, dot / (norm_a * norm_b)))


def format_query_for_model(model_name: str, query: str) -> str:
    """Apply recommended retrieval instruction prefix for BGE English embedding models."""
    cleaned = query.strip()
    if "bge-" in model_name.lower() and not cleaned.startswith(BGE_QUERY_INSTRUCTION):
        return f"{BGE_QUERY_INSTRUCTION}{cleaned}"
    return cleaned


class SentenceTransformerEmbeddingService:
    """Production local open-source embedding service backed by Sentence Transformers."""

    def __init__(
        self,
        *,
        model_name: str = "BAAI/bge-small-en-v1.5",
        expected_dimension: int = 384,
        device: str | None = None,
    ) -> None:
        self._model_name = model_name
        self._dimension = expected_dimension
        self._device = device if device and device != "auto" else None
        self._model = None

    @property
    def dimension(self) -> int:
        return self._dimension

    @property
    def model_name(self) -> str:
        return self._model_name

    def _load_model(self):  # type: ignore[no-untyped-def]
        if self._model is None:
            from sentence_transformers import SentenceTransformer

            self._model = SentenceTransformer(self._model_name, device=self._device)
            detected_dim = self._model.get_sentence_embedding_dimension()
            if detected_dim is not None and int(detected_dim) != self._dimension:
                raise ValueError(
                    f"Loaded model '{self._model_name}' produces {detected_dim}-dim vectors, "
                    f"but EMBEDDING_DIMENSION is configured as {self._dimension}."
                )
        return self._model

    def embed_documents(self, texts: Sequence[str], *, batch_size: int = 32) -> list[list[float]]:
        if not texts:
            return []
        model = self._load_model()
        raw_vectors = model.encode(
            list(texts),
            batch_size=batch_size,
            normalize_embeddings=True,
            show_progress_bar=False,
        )
        return [validate_embedding_vector(vec.tolist(), self._dimension) for vec in raw_vectors]

    def embed_query(self, query: str) -> list[float]:
        if not query.strip():
            raise ValueError("Cannot embed an empty query.")
        prefixed = format_query_for_model(self._model_name, query)
        model = self._load_model()
        raw_vec = model.encode(
            prefixed,
            normalize_embeddings=True,
            show_progress_bar=False,
        )
        return validate_embedding_vector(raw_vec.tolist(), self._dimension)


class DeterministicHashEmbeddingProvider:
    """Lightweight deterministic bag-of-ngrams embedding provider strictly for offline unit tests."""

    def __init__(self, *, dimension: int = 384, model_name: str = "test-deterministic-hash") -> None:
        self._dimension = dimension
        self._model_name = model_name

    @property
    def dimension(self) -> int:
        return self._dimension

    @property
    def model_name(self) -> str:
        return self._model_name

    def _encode_one(self, text: str) -> list[float]:
        tokens = _WORD_RE.findall(text.lower())
        if not tokens:
            tokens = ["_empty_"]
        # Include unigrams and bigrams so semantically overlapping phrases cluster closely
        features = list(tokens) + [f"{tokens[i]}_{tokens[i + 1]}" for i in range(len(tokens) - 1)]
        accum = [0.0] * self._dimension
        for feat in features:
            digest = hashlib.blake2b(feat.encode("utf-8"), digest_size=8).digest()
            bucket = int.from_bytes(digest[:4], "big") % self._dimension
            sign = 1.0 if (digest[4] & 1) == 0 else -1.0
            accum[bucket] += sign
        return validate_embedding_vector(accum, self._dimension)

    def embed_documents(self, texts: Sequence[str], *, batch_size: int = 32) -> list[list[float]]:
        _ = batch_size
        return [self._encode_one(text) for text in texts]

    def embed_query(self, query: str) -> list[float]:
        if not query.strip():
            raise ValueError("Cannot embed an empty query.")
        return self._encode_one(query)


@lru_cache(maxsize=1)
def _cached_embedding_service(
    model_name: str, dimension: int, device: str
) -> SentenceTransformerEmbeddingService:
    return SentenceTransformerEmbeddingService(
        model_name=model_name,
        expected_dimension=dimension,
        device=device,
    )


def get_embedding_service(settings: Settings) -> SentenceTransformerEmbeddingService:
    """Return process-wide cached SentenceTransformerEmbeddingService."""
    return _cached_embedding_service(
        settings.embedding_model_name,
        settings.embedding_dimension,
        settings.nli_device,
    )
