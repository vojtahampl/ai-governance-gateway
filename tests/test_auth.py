"""
Unit tests for authentication service.
These tests do not require a database connection.
"""
from datetime import datetime, timedelta, timezone
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from app.auth.service import authenticate, extract_bearer_token, hash_api_key
from app.exceptions import AuthenticationError


def test_extract_bearer_token_valid():
    token = extract_bearer_token("Bearer my-api-key-123")
    assert token == "my-api-key-123"


def test_extract_bearer_token_missing():
    assert extract_bearer_token(None) is None


def test_extract_bearer_token_malformed():
    assert extract_bearer_token("my-api-key") is None
    assert extract_bearer_token("Basic abc123") is None
    assert extract_bearer_token("Bearer") is None
    assert extract_bearer_token("Bearer ") is None


def test_hash_api_key_deterministic():
    with patch("app.auth.service.get_settings") as mock_settings:
        mock_settings.return_value.secret_key = "test-secret"
        hash1 = hash_api_key("my-key")
        hash2 = hash_api_key("my-key")
        assert hash1 == hash2


def test_hash_api_key_different_keys():
    with patch("app.auth.service.get_settings") as mock_settings:
        mock_settings.return_value.secret_key = "test-secret"
        hash1 = hash_api_key("key-a")
        hash2 = hash_api_key("key-b")
        assert hash1 != hash2


@pytest.mark.asyncio
async def test_authenticate_raises_on_short_key():
    mock_db = AsyncMock()
    with pytest.raises(AuthenticationError):
        await authenticate("short", mock_db)


@pytest.mark.asyncio
async def test_authenticate_raises_on_unknown_key():
    mock_db = AsyncMock()
    mock_result = MagicMock()
    mock_result.scalar_one_or_none.return_value = None
    mock_db.execute = AsyncMock(return_value=mock_result)

    with patch("app.auth.service.get_settings") as mock_settings:
        mock_settings.return_value.secret_key = "test-secret"
        with pytest.raises(AuthenticationError):
            await authenticate("a-valid-length-key-12345678", mock_db)


@pytest.mark.asyncio
async def test_authenticate_raises_on_expired_key():
    mock_db = AsyncMock()
    mock_client = MagicMock()
    mock_client.active = True
    mock_client.expires_at = datetime.now(timezone.utc) - timedelta(days=1)

    mock_result = MagicMock()
    mock_result.scalar_one_or_none.return_value = mock_client
    mock_db.execute = AsyncMock(return_value=mock_result)

    with patch("app.auth.service.get_settings") as mock_settings:
        mock_settings.return_value.secret_key = "test-secret"
        with pytest.raises(AuthenticationError) as exc_info:
            await authenticate("a-valid-length-key-12345678", mock_db)
    assert "expired" in exc_info.value.message.lower()


@pytest.mark.asyncio
async def test_authenticate_raises_on_inactive_client():
    mock_db = AsyncMock()
    mock_client = MagicMock()
    mock_client.active = False
    mock_client.expires_at = None

    mock_result = MagicMock()
    mock_result.scalar_one_or_none.return_value = mock_client
    mock_db.execute = AsyncMock(return_value=mock_result)

    with patch("app.auth.service.get_settings") as mock_settings:
        mock_settings.return_value.secret_key = "test-secret"
        with pytest.raises(AuthenticationError) as exc_info:
            await authenticate("a-valid-length-key-12345678", mock_db)
    assert "revoked" in exc_info.value.message.lower()


@pytest.mark.asyncio
async def test_authenticate_succeeds_with_previous_key_in_grace_period():
    """Old key should work during the 24h grace period after rotation."""
    mock_db = AsyncMock()

    # First query (current key) returns None
    mock_result_none = MagicMock()
    mock_result_none.scalar_one_or_none.return_value = None

    # Second query (previous key with valid grace period) returns a client
    mock_client = MagicMock()
    mock_client.active = True
    mock_client.expires_at = None
    mock_result_found = MagicMock()
    mock_result_found.scalar_one_or_none.return_value = mock_client

    mock_db.execute = AsyncMock(side_effect=[mock_result_none, mock_result_found])

    with patch("app.auth.service.get_settings") as mock_settings:
        mock_settings.return_value.secret_key = "test-secret"
        result = await authenticate("a-valid-length-key-12345678", mock_db)
    assert result is mock_client


@pytest.mark.asyncio
async def test_authenticate_fails_with_previous_key_after_grace_period():
    """Old key should NOT work after grace period expires."""
    mock_db = AsyncMock()

    # Both queries return None (current key miss + grace period expired)
    mock_result_none = MagicMock()
    mock_result_none.scalar_one_or_none.return_value = None
    mock_db.execute = AsyncMock(return_value=mock_result_none)

    with patch("app.auth.service.get_settings") as mock_settings:
        mock_settings.return_value.secret_key = "test-secret"
        with pytest.raises(AuthenticationError):
            await authenticate("a-valid-length-key-12345678", mock_db)
