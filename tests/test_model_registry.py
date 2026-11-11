"""
Unit tests for model registry — alias resolution, model lookup, listing.
"""
from app.config.model_registry import (
    MODEL_ALIASES,
    MODEL_REGISTRY,
    get_model_config,
    list_aliases,
    list_models,
    resolve_alias,
)

# --- Alias resolution ---

def test_resolve_known_alias():
    assert resolve_alias("latest") == "gpt-4.1"


def test_resolve_provider_alias():
    assert resolve_alias("anthropic-latest") == "claude-sonnet-4-6"


def test_resolve_unknown_alias_returns_input():
    assert resolve_alias("nonexistent-model") == "nonexistent-model"


def test_resolve_actual_model_id_unchanged():
    assert resolve_alias("gpt-4o") == "gpt-4o"


def test_all_aliases_resolve_to_existing_models():
    """Every alias must point to a model that exists in the registry."""
    for alias, target in MODEL_ALIASES.items():
        assert target in MODEL_REGISTRY, f"Alias '{alias}' points to unknown model '{target}'"


# --- Model config lookup ---

def test_get_model_config_direct():
    config = get_model_config("gpt-4o")
    assert config is not None
    assert config.provider == "openai"
    assert config.provider_model == "gpt-4o"


def test_get_model_config_via_alias():
    config = get_model_config("latest")
    assert config is not None
    assert config.gateway_id == "gpt-4.1"


def test_get_model_config_unknown_returns_none():
    assert get_model_config("nonexistent-model-xyz") is None


def test_model_config_is_frozen():
    config = get_model_config("gpt-4o")
    with __import__("pytest").raises(AttributeError):
        config.provider = "modified"


# --- Model listing ---

def test_list_models_returns_only_enabled():
    models = list_models()
    assert all(m.enabled for m in models)
    assert len(models) > 0


def test_list_models_contains_known_models():
    model_ids = {m.gateway_id for m in list_models()}
    assert "gpt-4o" in model_ids
    assert "claude-sonnet-4-6" in model_ids


# --- Alias listing ---

def test_list_aliases_returns_copy():
    aliases = list_aliases()
    assert isinstance(aliases, dict)
    assert "latest" in aliases
    # Modifying the copy should not affect the original
    aliases["test-alias"] = "test-model"
    assert "test-alias" not in MODEL_ALIASES


# --- Failover chain ---

def test_failover_models_exist_in_registry():
    """Every failover_model reference must point to an existing model."""
    for model_id, config in MODEL_REGISTRY.items():
        if config.failover_model:
            assert config.failover_model in MODEL_REGISTRY, (
                f"Model '{model_id}' has failover_model '{config.failover_model}' "
                f"which doesn't exist in registry"
            )


def test_failover_uses_different_provider():
    """Failover should route to a different provider (otherwise it's pointless)."""
    for model_id, config in MODEL_REGISTRY.items():
        if config.failover_model:
            failover = MODEL_REGISTRY[config.failover_model]
            assert config.provider != failover.provider, (
                f"Model '{model_id}' fails over to '{config.failover_model}' "
                f"on the same provider '{config.provider}'"
            )


# --- Provider coverage ---

def test_registry_covers_all_providers():
    providers = {m.provider for m in MODEL_REGISTRY.values()}
    assert "openai" in providers
    assert "anthropic" in providers
    assert "ollama-local" in providers
    assert "azure-openai" in providers
