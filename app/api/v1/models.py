import logging
from typing import Annotated

from fastapi import APIRouter, Depends, Header
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.service import authenticate, extract_bearer_token
from app.config.model_registry import list_aliases, list_models
from app.database import get_db

logger = logging.getLogger(__name__)
router = APIRouter()


class ModelInfo(BaseModel):
    id: str = Field(..., description="Model ID — use this value as `model` in `POST /v1/chat/completions`.", examples=["gpt-4o-mini"])
    provider: str = Field(..., description="AI provider that serves this model.", examples=["openai"])
    description: str = Field(..., description="Human-readable model description.")
    available: bool = Field(..., description="`true` if the provider is currently reachable. Unavailable models will return a `502` error if used.")


class AliasInfo(BaseModel):
    alias: str = Field(..., description="Alias name — use this as `model` instead of the full ID.", examples=["latest"])
    resolves_to: str = Field(..., description="Actual model ID this alias points to.", examples=["gpt-4.1"])


class ModelsResponse(BaseModel):
    models: list[ModelInfo] = Field(..., description="Models available to your API key. Only models permitted by your policy are included.")
    aliases: list[AliasInfo] = Field(default_factory=list, description="Convenience aliases that resolve to a specific model.")


@router.get(
    "/models",
    response_model=ModelsResponse,
    summary="List Available Models",
    description=(
        "Returns the list of AI models available to your API key. "
        "The list is filtered to models allowed by your assigned policy — "
        "models outside your policy are not shown.\n\n"
        "Use the `id` field from this response as the `model` parameter in `/v1/chat/completions`.\n\n"
        "**Required header:** `Authorization: Bearer gw-your-api-key`"
    ),
    responses={
        401: {"description": "Missing or invalid API key"},
    },
)
async def list_available_models(
    authorization: Annotated[str | None, Header()] = None,
    db: AsyncSession = Depends(get_db),
):
    raw_key = extract_bearer_token(authorization)
    if not raw_key:
        from fastapi import HTTPException
        raise HTTPException(status_code=401, detail={"error": {"code": "unauthorized", "message": "Missing API key", "request_id": ""}})

    client = await authenticate(raw_key, db)
    allowed = set(client.policy.allowed_models)

    models = [
        ModelInfo(
            id=m.gateway_id,
            provider=m.provider,
            description=m.description,
            available=m.enabled,
        )
        for m in list_models()
        if m.gateway_id in allowed
    ]

    # Include aliases that resolve to models the client has access to
    aliases = [
        AliasInfo(alias=alias, resolves_to=target)
        for alias, target in list_aliases().items()
        if target in allowed
    ]

    return ModelsResponse(models=models, aliases=aliases)
