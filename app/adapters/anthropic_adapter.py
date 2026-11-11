import inspect
import logging
from collections.abc import AsyncGenerator

from anthropic import APIConnectionError, APIError, APIStatusError, AsyncAnthropic, RateLimitError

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


def _drop_unsupported(kwargs: dict, fn) -> tuple[dict, tuple[str, ...]]:
    """Odstrani z `kwargs` to, co instalovane SDK neprijima, a vrati i seznam vyhozenych.

    Proc to existuje: `anthropic` 1.x zrusilo `temperature` (vzorkovani se ridi
    `effort`/`speed`), takze jeho predani skonci `TypeError` jeste pred odeslanim
    pozadavku — tedy chybou 500 u parametru, ktery driv fungoval. Testy to
    neodhalily, protoze `messages.create` je v nich nahrazeny mockem, ktery
    prijima cokoli; defekt je videt teprve proti skutecne knihovne.

    Polarita je zamerna: parametr se **zahodi**, ale nikdy mlcky — volajici se to
    dozvi z `unsupported_params` v odpovedi a provoz z varovani v logu. Odmitnout
    cely pozadavek by rozbilo klienty, kteri `temperature` posilaji ve vychozim
    nastaveni; predstirat, ze se uplatnil, by byla nepravda.
    """
    try:
        allowed = set(inspect.signature(fn).parameters)
    except (TypeError, ValueError):
        # Podpis nejde precist (napr. mock): nic nefiltrujeme, chovani zustava jako driv.
        return kwargs, ()
    if "kwargs" in allowed:  # **kwargs prijima vse
        return kwargs, ()
    dropped = tuple(sorted(k for k in kwargs if k not in allowed))
    if not dropped:
        return kwargs, ()
    return {k: v for k, v in kwargs.items() if k not in dropped}, dropped


class AnthropicAdapter(ProviderAdapter):

    def __init__(self, api_key: str, timeout: int = 120) -> None:
        self._client = AsyncAnthropic(api_key=api_key, timeout=timeout)

    @property
    def provider_name(self) -> str:
        return "anthropic"

    def unsupported_params(self, request: NormalizedRequest) -> tuple[str, ...]:
        volitelne: dict = {}
        if request.temperature is not None:
            volitelne["temperature"] = request.temperature
        _, zahozene = _drop_unsupported(volitelne, self._client.messages.create)
        return zahozene

    async def complete(self, request: NormalizedRequest) -> NormalizedResponse:
        # Anthropic requires system prompt as a separate parameter, not in messages[]
        system_content: str | None = None
        user_messages = []

        for msg in request.messages:
            if msg.role == "system":
                # Concatenate multiple system messages (edge case)
                system_content = (system_content + "\n" + msg.content) if system_content else msg.content
            else:
                user_messages.append({"role": msg.role, "content": msg.content})

        if not user_messages:
            raise ProviderError("anthropic", "Anthropic requires at least one non-system message")

        kwargs: dict = {
            "model": request.provider_model,
            "messages": user_messages,
            "max_tokens": request.max_tokens or 1024,  # Anthropic requires max_tokens
        }
        if system_content:
            kwargs["system"] = system_content
        if request.temperature is not None:
            kwargs["temperature"] = request.temperature

        kwargs, unsupported = _drop_unsupported(kwargs, self._client.messages.create)
        if unsupported:
            logger.warning(
                "Anthropic SDK neprijima parametry %s — NEUPLATNENY (model=%s)",
                ", ".join(unsupported), request.provider_model,
            )

        try:
            response = await self._client.messages.create(**kwargs)
        except APIConnectionError as e:
            logger.error("Anthropic connection error", exc_info=e)
            raise ProviderUnavailableError("anthropic") from e
        except RateLimitError as e:
            logger.warning("Anthropic rate limit hit — gateway is being throttled by provider")
            raise ProviderError("anthropic", "Provider rate limit exceeded") from e
        except APIStatusError as e:
            if e.status_code == 401:
                logger.critical("Anthropic authentication failed — check ANTHROPIC_API_KEY configuration")
                raise ProviderError("anthropic", "Provider authentication failure") from e
            if e.status_code == 529:
                raise ProviderUnavailableError("anthropic") from e
            logger.error("Anthropic API error: status=%s", e.status_code)
            raise ProviderError("anthropic", f"Provider error: {e.status_code}") from e
        except APIError as e:
            logger.error("Anthropic unexpected API error", exc_info=e)
            raise ProviderError("anthropic", "Unexpected provider error") from e

        # Normalize Anthropic response to gateway format
        content_text = ""
        if response.content and len(response.content) > 0:
            content_text = response.content[0].text if hasattr(response.content[0], "text") else ""

        choices = [
            Choice(
                index=0,
                message=Message(role="assistant", content=content_text),
                finish_reason=response.stop_reason or "stop",
            )
        ]
        usage = TokenUsage(
            prompt_tokens=response.usage.input_tokens,
            completion_tokens=response.usage.output_tokens,
            total_tokens=response.usage.input_tokens + response.usage.output_tokens,
        )
        return NormalizedResponse(
            provider="anthropic",
            provider_model=response.model,
            choices=choices,
            usage=usage,
            provider_request_id=response.id,
            unsupported_params=unsupported,
        )

    async def stream_complete(self, request: NormalizedRequest) -> AsyncGenerator[StreamingChunk, None]:
        system_content: str | None = None
        user_messages = []
        for msg in request.messages:
            if msg.role == "system":
                system_content = (system_content + "\n" + msg.content) if system_content else msg.content
            else:
                user_messages.append({"role": msg.role, "content": msg.content})
        if not user_messages:
            raise ProviderError("anthropic", "Anthropic requires at least one non-system message")

        kwargs: dict = {"model": request.provider_model, "messages": user_messages,
                        "max_tokens": request.max_tokens or 1024}
        if system_content:
            kwargs["system"] = system_content
        if request.temperature is not None:
            kwargs["temperature"] = request.temperature

        kwargs, unsupported = _drop_unsupported(kwargs, self._client.messages.stream)
        if unsupported:
            logger.warning(
                "Anthropic SDK neprijima parametry %s — NEUPLATNENY ve streamu (model=%s)",
                ", ".join(unsupported), request.provider_model,
            )

        try:
            async with self._client.messages.stream(**kwargs) as stream:
                input_tokens = 0
                output_tokens = 0
                async for event in stream:
                    if hasattr(event, 'type'):
                        if event.type == "message_start" and hasattr(event, 'message'):
                            input_tokens = getattr(event.message.usage, 'input_tokens', 0)
                        elif event.type == "content_block_delta" and hasattr(event, 'delta'):
                            yield StreamingChunk(delta_content=getattr(event.delta, 'text', ''))
                        elif event.type == "message_delta" and hasattr(event, 'usage'):
                            output_tokens = getattr(event.usage, 'output_tokens', 0)
                            yield StreamingChunk(
                                delta_content="",
                                finish_reason=getattr(event.delta, 'stop_reason', 'stop') if hasattr(event, 'delta') else 'stop',
                                usage=TokenUsage(input_tokens, output_tokens, input_tokens + output_tokens),
                            )
        except APIConnectionError as e:
            raise ProviderUnavailableError("anthropic") from e
        except (RateLimitError, APIStatusError, APIError) as e:
            raise ProviderError("anthropic", str(e)) from e

    async def health_check(self) -> ProviderStatus:
        try:
            # Minimal completion to verify reachability
            await self._client.messages.create(
                model="claude-haiku-4-5-20251001",
                messages=[{"role": "user", "content": "ping"}],
                max_tokens=1,
            )
            return ProviderStatus.REACHABLE
        except APIConnectionError:
            return ProviderStatus.UNREACHABLE
        except Exception:
            # Any other error (auth, rate limit) means provider is reachable
            return ProviderStatus.REACHABLE
