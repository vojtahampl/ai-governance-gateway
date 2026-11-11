import logging
from collections.abc import AsyncGenerator

from openai import APIConnectionError, APIError, APIStatusError, AsyncOpenAI, RateLimitError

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


class OpenAIAdapter(ProviderAdapter):

    def __init__(self, api_key: str, timeout: int = 120) -> None:
        self._client = AsyncOpenAI(api_key=api_key, timeout=timeout)

    @property
    def provider_name(self) -> str:
        return "openai"

    async def complete(self, request: NormalizedRequest) -> NormalizedResponse:
        messages = [{"role": m.role, "content": m.content} for m in request.messages]

        kwargs: dict = {
            "model": request.provider_model,
            "messages": messages,
        }
        if request.max_tokens is not None:
            kwargs["max_tokens"] = request.max_tokens
        if request.temperature is not None:
            kwargs["temperature"] = request.temperature

        try:
            response = await self._client.chat.completions.create(**kwargs)
        except APIConnectionError as e:
            logger.error("OpenAI connection error", exc_info=e)
            raise ProviderUnavailableError("openai") from e
        except RateLimitError as e:
            logger.warning("OpenAI rate limit hit — gateway is being throttled by provider")
            raise ProviderError("openai", "Provider rate limit exceeded") from e
        except APIStatusError as e:
            if e.status_code == 401:
                # This means the gateway's own API key is misconfigured — critical alert
                logger.critical("OpenAI authentication failed — check OPENAI_API_KEY configuration")
                raise ProviderError("openai", "Provider authentication failure") from e
            logger.error("OpenAI API error: status=%s body=%s", e.status_code, e.body)
            raise ProviderError("openai", f"Provider error: {e.status_code}") from e
        except APIError as e:
            logger.error("OpenAI unexpected API error", exc_info=e)
            raise ProviderError("openai", "Unexpected provider error") from e

        choices = [
            Choice(
                index=c.index,
                message=Message(role=c.message.role, content=c.message.content or ""),
                finish_reason=c.finish_reason or "stop",
            )
            for c in response.choices
        ]
        usage = TokenUsage(
            prompt_tokens=response.usage.prompt_tokens,
            completion_tokens=response.usage.completion_tokens,
            total_tokens=response.usage.total_tokens,
        )
        return NormalizedResponse(
            provider="openai",
            provider_model=response.model,
            choices=choices,
            usage=usage,
            provider_request_id=response.id,
        )

    async def stream_complete(self, request: NormalizedRequest) -> AsyncGenerator[StreamingChunk, None]:
        messages = [{"role": m.role, "content": m.content} for m in request.messages]
        kwargs: dict = {"model": request.provider_model, "messages": messages, "stream": True,
                        "stream_options": {"include_usage": True}}
        if request.max_tokens is not None:
            kwargs["max_tokens"] = request.max_tokens
        if request.temperature is not None:
            kwargs["temperature"] = request.temperature

        try:
            stream = await self._client.chat.completions.create(**kwargs)
        except APIConnectionError as e:
            raise ProviderUnavailableError("openai") from e
        except (RateLimitError, APIStatusError, APIError) as e:
            raise ProviderError("openai", str(e)) from e

        async for chunk in stream:
            delta = chunk.choices[0].delta if chunk.choices else None
            content = delta.content if delta and delta.content else ""
            finish = chunk.choices[0].finish_reason if chunk.choices else None
            usage = None
            if chunk.usage:
                usage = TokenUsage(chunk.usage.prompt_tokens, chunk.usage.completion_tokens, chunk.usage.total_tokens)
            if content or finish or usage:
                yield StreamingChunk(delta_content=content, finish_reason=finish, usage=usage)

    async def health_check(self) -> ProviderStatus:
        try:
            await self._client.models.list()
            return ProviderStatus.REACHABLE
        except Exception:
            return ProviderStatus.UNREACHABLE
