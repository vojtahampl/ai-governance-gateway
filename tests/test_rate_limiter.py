"""
Unit tests for rate limiter service.
Redis is mocked — no real Redis connection required.
Tests reflect DECISION-002: pre-call check + post-call increment pattern.
"""
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from app.exceptions import RateLimitError
from app.rate_limiter.service import (
    check_and_increment_rpm,
    check_tpd_budget,
    increment_tpd,
)


@pytest.fixture
def mock_settings():
    settings = MagicMock()
    settings.get_rpm_for_tier.return_value = 60
    settings.get_tpd_for_tier.return_value = 500_000
    settings.rate_limit_tpd_warn_threshold = 0.80
    return settings


# --- RPM tests ---

@pytest.mark.asyncio
async def test_rpm_allows_request_under_limit(mock_settings):
    mock_redis = AsyncMock()
    mock_redis.incr = AsyncMock(return_value=1)
    mock_redis.expire = AsyncMock()

    with patch("app.rate_limiter.service.get_settings", return_value=mock_settings):
        with patch("app.rate_limiter.service.get_redis", return_value=mock_redis):
            await check_and_increment_rpm("client-123", "standard")


@pytest.mark.asyncio
async def test_rpm_blocks_request_over_limit(mock_settings):
    mock_redis = AsyncMock()
    mock_redis.incr = AsyncMock(return_value=61)  # Over limit of 60
    mock_redis.ttl = AsyncMock(return_value=45)

    with patch("app.rate_limiter.service.get_settings", return_value=mock_settings):
        with patch("app.rate_limiter.service.get_redis", return_value=mock_redis):
            with pytest.raises(RateLimitError) as exc_info:
                await check_and_increment_rpm("client-123", "standard")
            assert exc_info.value.retry_after_seconds == 45


@pytest.mark.asyncio
async def test_rpm_fails_open_on_redis_error(mock_settings):
    mock_redis = AsyncMock()
    mock_redis.incr = AsyncMock(side_effect=ConnectionError("Redis unavailable"))

    with patch("app.rate_limiter.service.get_settings", return_value=mock_settings):
        with patch("app.rate_limiter.service.get_redis", return_value=mock_redis):
            # Should NOT raise — fail open
            await check_and_increment_rpm("client-123", "standard")


# --- TPD pre-call check tests (DECISION-002) ---

@pytest.mark.asyncio
async def test_tpd_budget_allows_request_under_limit(mock_settings):
    mock_redis = AsyncMock()
    mock_redis.get = AsyncMock(return_value="100000")  # 100k of 500k used

    with patch("app.rate_limiter.service.get_settings", return_value=mock_settings):
        with patch("app.rate_limiter.service.get_redis", return_value=mock_redis):
            await check_tpd_budget("client-123", "standard")


@pytest.mark.asyncio
async def test_tpd_budget_blocks_when_exhausted(mock_settings):
    mock_redis = AsyncMock()
    mock_redis.get = AsyncMock(return_value="500000")  # Exactly at limit

    with patch("app.rate_limiter.service.get_settings", return_value=mock_settings):
        with patch("app.rate_limiter.service.get_redis", return_value=mock_redis):
            with pytest.raises(RateLimitError) as exc_info:
                await check_tpd_budget("client-123", "standard")
            assert "exhausted" in exc_info.value.message.lower()


@pytest.mark.asyncio
async def test_tpd_budget_blocks_when_over_limit(mock_settings):
    mock_redis = AsyncMock()
    mock_redis.get = AsyncMock(return_value="600000")  # Over limit

    with patch("app.rate_limiter.service.get_settings", return_value=mock_settings):
        with patch("app.rate_limiter.service.get_redis", return_value=mock_redis):
            with pytest.raises(RateLimitError):
                await check_tpd_budget("client-123", "standard")


@pytest.mark.asyncio
async def test_tpd_budget_allows_when_no_prior_usage(mock_settings):
    mock_redis = AsyncMock()
    mock_redis.get = AsyncMock(return_value=None)  # No counter yet

    with patch("app.rate_limiter.service.get_settings", return_value=mock_settings):
        with patch("app.rate_limiter.service.get_redis", return_value=mock_redis):
            await check_tpd_budget("client-123", "standard")


@pytest.mark.asyncio
async def test_tpd_budget_fails_open_on_redis_error(mock_settings):
    mock_redis = AsyncMock()
    mock_redis.get = AsyncMock(side_effect=ConnectionError("Redis unavailable"))

    with patch("app.rate_limiter.service.get_settings", return_value=mock_settings):
        with patch("app.rate_limiter.service.get_redis", return_value=mock_redis):
            # Should NOT raise — fail open
            await check_tpd_budget("client-123", "standard")


# --- TPD post-call increment tests ---

@pytest.mark.asyncio
async def test_increment_tpd_first_call_sets_ttl(mock_settings):
    mock_redis = AsyncMock()
    mock_redis.incrby = AsyncMock(return_value=1500)  # Same value as tokens_used → first increment

    with patch("app.rate_limiter.service.get_settings", return_value=mock_settings):
        with patch("app.rate_limiter.service.get_redis", return_value=mock_redis):
            await increment_tpd("client-123", 1500)
            mock_redis.expire.assert_awaited_once()


@pytest.mark.asyncio
async def test_increment_tpd_subsequent_call_no_ttl_reset(mock_settings):
    mock_redis = AsyncMock()
    mock_redis.incrby = AsyncMock(return_value=101500)  # More than tokens — not first increment

    with patch("app.rate_limiter.service.get_settings", return_value=mock_settings):
        with patch("app.rate_limiter.service.get_redis", return_value=mock_redis):
            await increment_tpd("client-123", 1500)
            mock_redis.expire.assert_not_awaited()


@pytest.mark.asyncio
async def test_increment_tpd_fails_open_on_redis_error(mock_settings):
    mock_redis = AsyncMock()
    mock_redis.incrby = AsyncMock(side_effect=ConnectionError("Redis unavailable"))

    with patch("app.rate_limiter.service.get_settings", return_value=mock_settings):
        with patch("app.rate_limiter.service.get_redis", return_value=mock_redis):
            # Should NOT raise — fail open
            await increment_tpd("client-123", 1000)
