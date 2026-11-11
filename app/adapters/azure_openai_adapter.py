"""Azure OpenAI adapter — authenticates via Entra service principal (client_credentials)."""
import logging
import time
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

# Azure AD token is cached and refreshed 5 min before expiry.
_token_cache: dict = {"access_token": None, "expires_at": 0}
_token_http = httpx.AsyncClient(timeout=10)


async def _get_azure_token(tenant_id: str, client_id: str, client_secret: str) -> str:
    """Obtain or reuse a cached Azure AD access token (client_credentials flow)."""
    now = time.time()
    if _token_cache["access_token"] and _token_cache["expires_at"] > now + 300:
        return _token_cache["access_token"]

    url = f"https://login.microsoftonline.com/{tenant_id}/oauth2/v2.0/token"
    r = await _token_http.post(url, data={
        "grant_type": "client_credentials",
        "client_id": client_id,
        "client_secret": client_secret,
        "scope": "https://cognitiveservices.azure.com/.default",
    })
    r.raise_for_status()
    data = r.json()

    _token_cache["access_token"] = data["access_token"]
    _token_cache["expires_at"] = now + data.get("expires_in", 3600)
    return data["access_token"]


def invalidate_azure_token_cache() -> None:
    _token_cache["access_token"] = None
    _token_cache["expires_at"] = 0


class AzureOpenAIAdapter(ProviderAdapter):

    def __init__(
        self,
        endpoint: str,
        tenant_id: str,
        client_id: str,
        client_secret: str,
        api_version: str = "2024-10-21",
        timeout: int = 120,
    ) -> None:
        self._endpoint = endpoint.rstrip("/")
        self._tenant_id = tenant_id
        self._client_id = client_id
        self._client_secret = client_secret
        self._api_version = api_version
        self._timeout = timeout
        self._http = httpx.AsyncClient(timeout=timeout)

    @property
    def provider_name(self) -> str:
        return "azure-openai"

    def _url(self, deployment: str) -> str:
        return f"{self._endpoint}/openai/deployments/{deployment}/chat/completions?api-version={self._api_version}"

    async def _headers(self) -> dict:
        token = await _get_azure_token(self._tenant_id, self._client_id, self._client_secret)
        return {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}

    async def complete(self, request: NormalizedRequest) -> NormalizedResponse:
        messages = [{"role": m.role, "content": m.content} for m in request.messages]
        body: dict = {"messages": messages}
        if request.max_tokens is not None:
            body["max_tokens"] = request.max_tokens
        if request.temperature is not None:
            body["temperature"] = request.temperature

        try:
            r = await self._http.post(
                self._url(request.provider_model),
                headers=await self._headers(),
                json=body,
            )
            r.raise_for_status()
            data = r.json()
        except httpx.ConnectError as e:
            logger.error("Azure OpenAI connection error", exc_info=e)
            raise ProviderUnavailableError("azure-openai") from e
        except httpx.HTTPStatusError as e:
            logger.error("Azure OpenAI API error: status=%s", e.response.status_code)
            raise ProviderError("azure-openai", f"Provider error: {e.response.status_code}") from e
        except Exception as e:
            logger.error("Azure OpenAI unexpected error", exc_info=e)
            raise ProviderError("azure-openai", "Unexpected provider error") from e

        choices = [
            Choice(
                index=c["index"],
                message=Message(role=c["message"]["role"], content=c["message"].get("content", "")),
                finish_reason=c.get("finish_reason", "stop"),
            )
            for c in data.get("choices", [])
        ]
        usage_data = data.get("usage", {})
        usage = TokenUsage(
            prompt_tokens=usage_data.get("prompt_tokens", 0),
            completion_tokens=usage_data.get("completion_tokens", 0),
            total_tokens=usage_data.get("total_tokens", 0),
        )
        return NormalizedResponse(
            provider="azure-openai",
            provider_model=data.get("model", request.provider_model),
            choices=choices,
            usage=usage,
            provider_request_id=data.get("id"),
        )

    async def stream_complete(self, request: NormalizedRequest) -> AsyncGenerator[StreamingChunk, None]:
        messages = [{"role": m.role, "content": m.content} for m in request.messages]
        body: dict = {"messages": messages, "stream": True, "stream_options": {"include_usage": True}}
        if request.max_tokens is not None:
            body["max_tokens"] = request.max_tokens
        if request.temperature is not None:
            body["temperature"] = request.temperature

        try:
            async with self._http.stream(
                "POST", self._url(request.provider_model),
                headers=await self._headers(), json=body,
            ) as r:
                    r.raise_for_status()
                    buffer = ""
                    async for chunk_bytes in r.aiter_bytes():
                        buffer += chunk_bytes.decode("utf-8", errors="replace")
                        while "\n" in buffer:
                            line, buffer = buffer.split("\n", 1)
                            line = line.strip()
                            if not line.startswith("data: "):
                                continue
                            payload = line[6:].strip()
                            if payload == "[DONE]":
                                return
                            import json
                            try:
                                evt = json.loads(payload)
                            except json.JSONDecodeError:
                                continue
                            delta = ""
                            finish = None
                            usage = None
                            if evt.get("choices"):
                                c = evt["choices"][0]
                                delta = c.get("delta", {}).get("content", "") or ""
                                finish = c.get("finish_reason")
                            if evt.get("usage"):
                                u = evt["usage"]
                                usage = TokenUsage(u.get("prompt_tokens", 0), u.get("completion_tokens", 0), u.get("total_tokens", 0))
                            if delta or finish or usage:
                                yield StreamingChunk(delta_content=delta, finish_reason=finish, usage=usage)
        except httpx.ConnectError as e:
            raise ProviderUnavailableError("azure-openai") from e
        except Exception as e:
            raise ProviderError("azure-openai", str(e)) from e

    async def health_check(self) -> ProviderStatus:
        try:
            headers = await self._headers()
            r = await self._http.post(
                self._url("gpt-41-mini"),
                headers=headers,
                json={"messages": [{"role": "user", "content": "ping"}], "max_tokens": 1},
                timeout=5,
            )
            return ProviderStatus.REACHABLE if r.status_code == 200 else ProviderStatus.UNREACHABLE
        except Exception:
            return ProviderStatus.UNREACHABLE
