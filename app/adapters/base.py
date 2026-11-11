from abc import ABC, abstractmethod
from collections.abc import AsyncGenerator
from dataclasses import dataclass
from enum import Enum


class ProviderStatus(str, Enum):
    REACHABLE = "reachable"
    UNREACHABLE = "unreachable"


@dataclass
class Message:
    role: str  # "system" | "user" | "assistant"
    content: str


@dataclass
class NormalizedRequest:
    gateway_model_id: str
    provider_model: str
    messages: list[Message]
    max_tokens: int | None = None
    temperature: float | None = None


@dataclass
class Choice:
    index: int
    message: Message
    finish_reason: str


@dataclass
class TokenUsage:
    prompt_tokens: int
    completion_tokens: int
    total_tokens: int


@dataclass
class NormalizedResponse:
    provider: str
    provider_model: str
    choices: list[Choice]
    usage: TokenUsage
    provider_request_id: str | None = None
    # Parametry, ktere klient poslal, ale poskytovatel je NEPRIJAL a tedy se
    # NEUPLATNILY. Prazdna hodnota = vse pozadovane bylo predano. Existuje proto,
    # aby "nepodporovano" nebylo nerozlisitelne od "uplatneno" — mlceni by tady
    # znamenalo tvrdit klientovi neco, co se nestalo.
    unsupported_params: tuple[str, ...] = ()


@dataclass
class StreamingChunk:
    """One chunk of a streaming response."""
    delta_content: str
    finish_reason: str | None = None
    usage: TokenUsage | None = None  # set on final chunk if provider reports it


class ProviderAdapter(ABC):
    """Abstract base class for all LLM provider adapters."""

    @property
    @abstractmethod
    def provider_name(self) -> str:
        """Human-readable provider identifier (e.g. 'openai', 'anthropic')."""

    @abstractmethod
    async def complete(self, request: NormalizedRequest) -> NormalizedResponse:
        """Send a completion request to the provider and return normalized response."""

    async def stream_complete(self, request: NormalizedRequest) -> AsyncGenerator[StreamingChunk, None]:
        """Stream completion chunks. Override in adapters that support streaming."""
        raise NotImplementedError(f"{self.provider_name} does not support streaming")
        yield  # pragma: no cover — make this a generator

    def unsupported_params(self, request: NormalizedRequest) -> tuple[str, ...]:
        """Parametry pozadavku, ktere tenhle poskytovatel NEPRIJME — zjisteno PRED volanim.

        Potrebuje to streamovana cesta: hlavicku odpovedi nelze pripojit ve chvili,
        kdy stream uz bezi, takze se to musi vedet dopredu. Nestreamovana cesta
        cte totez z `NormalizedResponse.unsupported_params` po volani.

        Vychozi chovani je "vse projde" — override patri jen adapteru, ktery vi
        o parametru, ktery jeho knihovna nebo API nezna.
        """
        return ()

    @abstractmethod
    async def health_check(self) -> ProviderStatus:
        """Check provider reachability. Must complete within health_check_timeout_seconds."""
