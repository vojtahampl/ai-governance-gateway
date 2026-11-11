from dataclasses import dataclass


@dataclass(frozen=True)
class ModelConfig:
    gateway_id: str
    provider: str
    provider_model: str
    description: str
    enabled: bool = True
    failover_model: str | None = None  # gateway_id of equivalent model on different provider


# Model registry — gateway model IDs mapped to provider models.
# Add new models here without changing any other code.
MODEL_REGISTRY: dict[str, ModelConfig] = {
    # OpenAI — flagship
    "gpt-4o": ModelConfig(
        gateway_id="gpt-4o",
        provider="openai",
        provider_model="gpt-4o",
        description="OpenAI GPT-4o",
        failover_model="claude-sonnet-4-6",
    ),
    "gpt-4o-mini": ModelConfig(
        gateway_id="gpt-4o-mini",
        provider="openai",
        provider_model="gpt-4o-mini",
        description="OpenAI GPT-4o Mini",
        failover_model="claude-haiku-4-5",
    ),
    # OpenAI — GPT-4.1 family
    "gpt-4.1": ModelConfig(
        gateway_id="gpt-4.1",
        provider="openai",
        provider_model="gpt-4.1",
        description="OpenAI GPT-4.1",
        failover_model="claude-sonnet-4-6",
    ),
    "gpt-4.1-mini": ModelConfig(
        gateway_id="gpt-4.1-mini",
        provider="openai",
        provider_model="gpt-4.1-mini",
        description="OpenAI GPT-4.1 Mini",
        failover_model="claude-haiku-4-5",
    ),
    "gpt-4.1-nano": ModelConfig(
        gateway_id="gpt-4.1-nano",
        provider="openai",
        provider_model="gpt-4.1-nano",
        description="OpenAI GPT-4.1 Nano",
    ),
    # OpenAI — reasoning models
    "o3": ModelConfig(
        gateway_id="o3",
        provider="openai",
        provider_model="o3",
        description="OpenAI o3 (reasoning)",
    ),
    "o3-mini": ModelConfig(
        gateway_id="o3-mini",
        provider="openai",
        provider_model="o3-mini",
        description="OpenAI o3 Mini (reasoning)",
    ),
    "o4-mini": ModelConfig(
        gateway_id="o4-mini",
        provider="openai",
        provider_model="o4-mini",
        description="OpenAI o4 Mini (reasoning)",
    ),
    # Anthropic — Claude family
    "claude-opus-4-6": ModelConfig(
        gateway_id="claude-opus-4-6",
        provider="anthropic",
        provider_model="claude-opus-4-6",
        description="Anthropic Claude Opus 4.6",
    ),
    "claude-sonnet-4-6": ModelConfig(
        gateway_id="claude-sonnet-4-6",
        provider="anthropic",
        provider_model="claude-sonnet-4-6",
        description="Anthropic Claude Sonnet 4.6",
        failover_model="gpt-4o",
    ),
    "claude-haiku-4-5": ModelConfig(
        gateway_id="claude-haiku-4-5",
        provider="anthropic",
        provider_model="claude-haiku-4-5-20251001",
        description="Anthropic Claude Haiku 4.5",
        failover_model="gpt-4o-mini",
    ),
    # Azure OpenAI
    "azure-gpt-4.1-mini": ModelConfig(
        gateway_id="azure-gpt-4.1-mini",
        provider="azure-openai",
        provider_model="gpt-41-mini",  # Azure deployment name
        description="Azure OpenAI GPT-4.1 Mini",
        failover_model="gpt-4.1-mini",
    ),
    # Ollama — local
    "qwen2.5:1.5b": ModelConfig(
        gateway_id="qwen2.5:1.5b",
        provider="ollama-local",
        provider_model="qwen2.5:1.5b",
        description="Qwen 2.5 1.5B (local)",
    ),
}

# Aliases — convenience names that resolve to a specific model.
# Clients can use "openai-latest" instead of remembering "gpt-4.1".
MODEL_ALIASES: dict[str, str] = {
    # Per-provider latest
    "openai-latest":    "gpt-4.1",
    "anthropic-latest": "claude-sonnet-4-6",
    "ollama-latest":    "qwen2.5:1.5b",
    # Per-provider cheapest
    "openai-fast":      "gpt-4.1-nano",
    "anthropic-fast":   "claude-haiku-4-5",
    # Per-provider smartest
    "openai-best":      "gpt-4.1",
    "anthropic-best":   "claude-opus-4-6",
    # Azure aliases
    "azure-latest":     "azure-gpt-4.1-mini",
    # Generic aliases
    "latest":           "gpt-4.1",
    "fast":             "gpt-4.1-nano",
    "best":             "claude-opus-4-6",
    "reasoning":        "o4-mini",
}


def resolve_alias(model_id: str) -> str:
    """Resolve alias to actual model ID. Returns input unchanged if not an alias."""
    return MODEL_ALIASES.get(model_id, model_id)


def get_model_config(gateway_model_id: str) -> ModelConfig | None:
    resolved = resolve_alias(gateway_model_id)
    return MODEL_REGISTRY.get(resolved)


def list_models() -> list[ModelConfig]:
    return [m for m in MODEL_REGISTRY.values() if m.enabled]


def list_aliases() -> dict[str, str]:
    return dict(MODEL_ALIASES)
