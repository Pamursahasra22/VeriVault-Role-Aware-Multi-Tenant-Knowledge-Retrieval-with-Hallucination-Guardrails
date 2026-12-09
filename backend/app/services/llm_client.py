"""Reusable local open-source LLM client (Ollama) with strict timeout, SSRF guards, and safe JSON parsing."""

from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Protocol, Sequence
from urllib.parse import urlparse

if TYPE_CHECKING:
    from app.core.config import Settings

_FENCED_JSON_RE = re.compile(r"```(?:json)?\s*(\{.*?\})\s*```", re.DOTALL | re.IGNORECASE)


class LLMClientError(RuntimeError):
    """Raised when the local LLM backend is unreachable, times out, or returns an invalid payload."""


@dataclass(frozen=True)
class LLMMessage:
    """Single chat message sent to a local LLM."""

    role: str  # system | user | assistant
    content: str


@dataclass(frozen=True)
class LLMResponse:
    """Normalized LLM completion output with latency metadata."""

    content: str
    model: str
    latency_ms: int
    prompt_tokens: int | None = None
    completion_tokens: int | None = None


class LLMClientProtocol(Protocol):
    """Protocol shared by OllamaLLMClient and deterministic offline test doubles."""

    @property
    def model_name(self) -> str: ...

    async def chat(
        self,
        messages: Sequence[LLMMessage],
        *,
        temperature: float | None = None,
        max_tokens: int | None = None,
        json_mode: bool = False,
    ) -> LLMResponse: ...


def validate_ollama_base_url(base_url: str) -> str:
    """Validate that the configured Ollama URL uses http/https and has a valid host."""
    cleaned = base_url.strip().rstrip("/")
    parsed = urlparse(cleaned)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise ValueError(f"Invalid OLLAMA_BASE_URL '{base_url}': must be an http(s) URL with a host.")
    return cleaned


def extract_json_object(raw_text: str) -> dict[str, Any]:
    """Safely parse a JSON object from raw LLM text or markdown-fenced ```json``` output."""
    text = (raw_text or "").strip()
    if not text:
        raise ValueError("LLM returned empty response when JSON object was expected.")

    # 1. Direct JSON parse
    try:
        parsed = json.loads(text)
        if isinstance(parsed, dict):
            return parsed
    except json.JSONDecodeError:
        pass

    # 2. Markdown code fence extraction
    fence_match = _FENCED_JSON_RE.search(text)
    if fence_match:
        parsed = json.loads(fence_match.group(1))
        if isinstance(parsed, dict):
            return parsed

    # 3. Balanced outer brace fallback
    first_brace = text.find("{")
    last_brace = text.rfind("}")
    if first_brace != -1 and last_brace > first_brace:
        parsed = json.loads(text[first_brace : last_brace + 1])
        if isinstance(parsed, dict):
            return parsed

    raise ValueError("Could not extract a valid JSON object from LLM output.")


class OllamaLLMClient:
    """Async HTTP client for locally hosted Ollama models (default: qwen2.5:3b)."""

    def __init__(
        self,
        *,
        base_url: str,
        model_name: str,
        default_temperature: float = 0.1,
        default_max_tokens: int = 1024,
        timeout_seconds: int = 60,
    ) -> None:
        self._base_url = validate_ollama_base_url(base_url)
        self._model_name = model_name.strip()
        self._default_temperature = default_temperature
        self._default_max_tokens = default_max_tokens
        self._timeout_seconds = timeout_seconds

    @property
    def model_name(self) -> str:
        return self._model_name

    @property
    def base_url(self) -> str:
        return self._base_url

    async def chat(
        self,
        messages: Sequence[LLMMessage],
        *,
        temperature: float | None = None,
        max_tokens: int | None = None,
        json_mode: bool = False,
    ) -> LLMResponse:
        """Send a non-streaming chat completion request to Ollama /api/chat."""
        import httpx

        payload: dict[str, Any] = {
            "model": self._model_name,
            "messages": [{"role": m.role, "content": m.content} for m in messages],
            "stream": False,
            "options": {
                "temperature": self._default_temperature if temperature is None else temperature,
                "num_predict": self._default_max_tokens if max_tokens is None else max_tokens,
            },
        }
        if json_mode:
            payload["format"] = "json"

        start_ts = time.perf_counter()
        try:
            async with httpx.AsyncClient(timeout=float(self._timeout_seconds)) as client:
                response = await client.post(f"{self._base_url}/api/chat", json=payload)
                response.raise_for_status()
                data = response.json()
        except Exception as exc:
            raise LLMClientError(f"Ollama chat request failed: {exc}") from exc

        elapsed_ms = int((time.perf_counter() - start_ts) * 1000)
        message_obj = data.get("message") if isinstance(data, dict) else None
        content = message_obj.get("content", "") if isinstance(message_obj, dict) else ""
        if not isinstance(content, str):
            raise LLMClientError("Ollama returned non-string message content.")

        return LLMResponse(
            content=content.strip(),
            model=str(data.get("model") or self._model_name),
            latency_ms=elapsed_ms,
            prompt_tokens=int(data["prompt_eval_count"]) if "prompt_eval_count" in data else None,
            completion_tokens=int(data["eval_count"]) if "eval_count" in data else None,
        )

    async def check_health(self) -> tuple[bool, str]:
        """Check whether Ollama is reachable and the configured model is pulled."""
        import httpx

        try:
            async with httpx.AsyncClient(timeout=5.0) as client:
                resp = await client.get(f"{self._base_url}/api/tags")
                resp.raise_for_status()
                body = resp.json()
            models = [m.get("name", "") for m in body.get("models", []) if isinstance(m, dict)]
            if any(m == self._model_name or m.startswith(f"{self._model_name}:") for m in models):
                return True, f"Ollama ready with model '{self._model_name}'"
            return False, f"Ollama reachable but model '{self._model_name}' is not pulled yet."
        except Exception as exc:
            return False, f"Ollama unreachable: {exc}"


_llm_client_singleton: OllamaLLMClient | None = None


def get_llm_client(settings: Settings) -> OllamaLLMClient:
    """Return cached OllamaLLMClient configured from validated application Settings."""
    global _llm_client_singleton
    if _llm_client_singleton is None:
        _llm_client_singleton = OllamaLLMClient(
            base_url=settings.ollama_base_url,
            model_name=settings.llm_model_name,
            default_temperature=settings.llm_temperature,
            default_max_tokens=settings.llm_max_tokens,
            timeout_seconds=settings.llm_timeout_seconds,
        )
    return _llm_client_singleton
