"""
Ollama local provider adapter.

Calls the Ollama /api/chat endpoint running on the same host.
Uses httpx directly (no Ollama SDK dependency).
"""
import json
import logging
import uuid
from collections.abc import AsyncGenerator

import httpx

from app.adapters.base import (
    Choice,
    Message,
    NormalizedRequest,
    NormalizedResponse,
    ProviderAdapter,
    ProviderStatus,
    StreamingChunk,
    TokenUsage,
)
from app.exceptions import ProviderError, ProviderUnavailableError

logger = logging.getLogger(__name__)

_PROVIDER = "ollama-local"


class OllamaAdapter(ProviderAdapter):

    def __init__(self, base_url: str = "http://localhost:11434", timeout: int = 120) -> None:
        self._base_url = base_url.rstrip("/")
        self._timeout = timeout
        # Shared async client — reused across requests
        self._client = httpx.AsyncClient(
            base_url=self._base_url,
            timeout=httpx.Timeout(timeout),
        )

    @property
    def provider_name(self) -> str:
        return _PROVIDER

    async def complete(self, request: NormalizedRequest) -> NormalizedResponse:
        payload: dict = {
            "model": request.provider_model,
            "messages": [{"role": m.role, "content": m.content} for m in request.messages],
            "stream": False,
        }

        options: dict = {}
        if request.max_tokens is not None:
            options["num_predict"] = request.max_tokens
        if request.temperature is not None:
            options["temperature"] = request.temperature
        if options:
            payload["options"] = options

        try:
            response = await self._client.post("/api/chat", json=payload)
        except httpx.ConnectError as e:
            logger.error("Ollama connection refused at %s — is the service running?", self._base_url)
            raise ProviderUnavailableError(_PROVIDER) from e
        except httpx.TimeoutException as e:
            logger.error("Ollama inference timed out after %ds", self._timeout)
            raise ProviderUnavailableError(_PROVIDER) from e
        except httpx.HTTPError as e:
            logger.error("Ollama HTTP error: %s", e)
            raise ProviderError(_PROVIDER, f"HTTP error: {e}") from e

        if response.status_code != 200:
            logger.error("Ollama returned status %d: %s", response.status_code, response.text[:300])
            raise ProviderError(_PROVIDER, f"Provider returned HTTP {response.status_code}")

        try:
            data = response.json()
        except Exception as e:
            raise ProviderError(_PROVIDER, "Invalid JSON in Ollama response") from e

        # Extract message content
        msg = data.get("message", {})
        content = msg.get("content", "")
        finish_reason = "stop" if data.get("done") else "length"

        # Token usage — Ollama reports prompt_eval_count and eval_count
        prompt_tokens: int = data.get("prompt_eval_count") or 0
        completion_tokens: int = data.get("eval_count") or 0
        total_tokens = prompt_tokens + completion_tokens

        return NormalizedResponse(
            provider=_PROVIDER,
            provider_model=request.provider_model,
            choices=[
                Choice(
                    index=0,
                    message=Message(role=msg.get("role", "assistant"), content=content),
                    finish_reason=finish_reason,
                )
            ],
            usage=TokenUsage(
                prompt_tokens=prompt_tokens,
                completion_tokens=completion_tokens,
                total_tokens=total_tokens,
            ),
            provider_request_id=str(uuid.uuid4()),
        )

    async def stream_complete(self, request: NormalizedRequest) -> AsyncGenerator[StreamingChunk, None]:
        payload: dict = {
            "model": request.provider_model,
            "messages": [{"role": m.role, "content": m.content} for m in request.messages],
            "stream": True,
        }
        options: dict = {}
        if request.max_tokens is not None:
            options["num_predict"] = request.max_tokens
        if request.temperature is not None:
            options["temperature"] = request.temperature
        if options:
            payload["options"] = options

        try:
            async with self._client.stream("POST", "/api/chat", json=payload) as response:
                async for line in response.aiter_lines():
                    if not line.strip():
                        continue
                    data = json.loads(line)
                    content = data.get("message", {}).get("content", "")
                    if data.get("done"):
                        prompt_tokens = data.get("prompt_eval_count", 0) or 0
                        completion_tokens = data.get("eval_count", 0) or 0
                        yield StreamingChunk(
                            delta_content=content, finish_reason="stop",
                            usage=TokenUsage(prompt_tokens, completion_tokens, prompt_tokens + completion_tokens),
                        )
                    else:
                        yield StreamingChunk(delta_content=content)
        except httpx.ConnectError as e:
            raise ProviderUnavailableError(_PROVIDER) from e
        except httpx.TimeoutException as e:
            raise ProviderUnavailableError(_PROVIDER) from e
        except httpx.HTTPError as e:
            raise ProviderError(_PROVIDER, f"HTTP error: {e}") from e

    async def health_check(self) -> ProviderStatus:
        try:
            r = await self._client.get("/api/tags", timeout=5)
            return ProviderStatus.REACHABLE if r.status_code == 200 else ProviderStatus.UNREACHABLE
        except Exception:
            return ProviderStatus.UNREACHABLE
