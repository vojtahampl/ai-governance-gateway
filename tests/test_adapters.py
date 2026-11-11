"""
Unit tests for adapter registry and base adapter contracts.
"""
from unittest.mock import MagicMock, patch

import pytest

from app.adapters.base import (
    Choice,
    Message,
    NormalizedRequest,
    NormalizedResponse,
    ProviderAdapter,
    StreamingChunk,
    TokenUsage,
)
from app.adapters.registry import get_adapter, get_adapter_registry

# --- Base dataclass contracts ---

def test_normalized_request_creation():
    req = NormalizedRequest(
        gateway_model_id="gpt-4o",
        provider_model="gpt-4o",
        messages=[Message(role="user", content="Hi")],
        max_tokens=100,
        temperature=0.7,
    )
    assert req.gateway_model_id == "gpt-4o"
    assert len(req.messages) == 1
    assert req.max_tokens == 100


def test_normalized_request_optional_fields():
    req = NormalizedRequest(
        gateway_model_id="gpt-4o",
        provider_model="gpt-4o",
        messages=[Message(role="user", content="Hi")],
    )
    assert req.max_tokens is None
    assert req.temperature is None


def test_normalized_response_creation():
    resp = NormalizedResponse(
        provider="openai",
        provider_model="gpt-4o",
        choices=[Choice(index=0, message=Message(role="assistant", content="Hello!"), finish_reason="stop")],
        usage=TokenUsage(prompt_tokens=10, completion_tokens=5, total_tokens=15),
    )
    assert resp.provider == "openai"
    assert resp.choices[0].finish_reason == "stop"
    assert resp.usage.total_tokens == 15


def test_token_usage_fields():
    usage = TokenUsage(prompt_tokens=100, completion_tokens=50, total_tokens=150)
    assert usage.prompt_tokens == 100
    assert usage.completion_tokens == 50
    assert usage.total_tokens == 150


def test_streaming_chunk_with_content():
    chunk = StreamingChunk(delta_content="Hello")
    assert chunk.delta_content == "Hello"
    assert chunk.finish_reason is None
    assert chunk.usage is None


def test_streaming_chunk_final():
    chunk = StreamingChunk(
        delta_content="",
        finish_reason="stop",
        usage=TokenUsage(prompt_tokens=10, completion_tokens=5, total_tokens=15),
    )
    assert chunk.finish_reason == "stop"
    assert chunk.usage.total_tokens == 15


# --- Registry ---

def test_get_adapter_unknown_provider_raises():
    """Requesting an unknown provider raises ProviderUnavailableError."""
    # Reset registry to ensure clean state
    import app.adapters.registry as reg
    from app.exceptions import ProviderUnavailableError
    original = reg._adapters
    try:
        reg._adapters = {"ollama-local": MagicMock()}
        with pytest.raises(ProviderUnavailableError):
            get_adapter("nonexistent-provider")
    finally:
        reg._adapters = original


def test_get_adapter_returns_registered():
    """Registry returns the correct adapter for a known provider."""
    import app.adapters.registry as reg
    mock_adapter = MagicMock(spec=ProviderAdapter)
    original = reg._adapters
    try:
        reg._adapters = {"test-provider": mock_adapter}
        result = get_adapter("test-provider")
        assert result is mock_adapter
    finally:
        reg._adapters = original


def test_registry_always_includes_ollama():
    """Ollama adapter is always registered regardless of API key config."""
    import app.adapters.registry as reg
    original = reg._adapters
    try:
        reg._adapters = None  # Force re-initialization
        with patch("app.adapters.registry.get_settings") as mock_settings:
            s = MagicMock()
            s.openai_api_key = None
            s.anthropic_api_key = None
            s.azure_openai_endpoint = None
            s.azure_openai_client_id = None
            s.ollama_base_url = "http://localhost:11434"
            s.provider_timeout_seconds = 30
            mock_settings.return_value = s
            registry = get_adapter_registry()
            assert "ollama-local" in registry
            assert "openai" not in registry
            assert "anthropic" not in registry
    finally:
        reg._adapters = original


def test_registry_includes_openai_when_key_set():
    import app.adapters.registry as reg
    original = reg._adapters
    try:
        reg._adapters = None
        with patch("app.adapters.registry.get_settings") as mock_settings:
            s = MagicMock()
            s.openai_api_key = "sk-test-key"
            s.anthropic_api_key = None
            s.azure_openai_endpoint = None
            s.azure_openai_client_id = None
            s.ollama_base_url = "http://localhost:11434"
            s.provider_timeout_seconds = 30
            mock_settings.return_value = s
            registry = get_adapter_registry()
            assert "openai" in registry
            assert "ollama-local" in registry
    finally:
        reg._adapters = original
