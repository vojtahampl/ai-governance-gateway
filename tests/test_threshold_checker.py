"""Tests for threshold alert rule checker."""

import time
from unittest.mock import AsyncMock, patch

import pytest

# ── _compare ──────────────────────────────────────────────────────────────────

def test_compare_gt():
    from app.alerting.threshold_checker import _compare
    assert _compare(100, "gt", 50) is True
    assert _compare(50, "gt", 100) is False
    assert _compare(50, "gt", 50) is False


def test_compare_gte():
    from app.alerting.threshold_checker import _compare
    assert _compare(50, "gte", 50) is True
    assert _compare(51, "gte", 50) is True
    assert _compare(49, "gte", 50) is False


def test_compare_lt():
    from app.alerting.threshold_checker import _compare
    assert _compare(10, "lt", 20) is True
    assert _compare(20, "lt", 20) is False
    assert _compare(21, "lt", 20) is False


def test_compare_lte():
    from app.alerting.threshold_checker import _compare
    assert _compare(20, "lte", 20) is True
    assert _compare(19, "lte", 20) is True
    assert _compare(21, "lte", 20) is False


def test_compare_eq():
    from app.alerting.threshold_checker import _compare
    assert _compare(42, "eq", 42) is True
    assert _compare(42, "eq", 43) is False


def test_compare_unknown_operator():
    from app.alerting.threshold_checker import _compare
    assert _compare(10, "unknown_op", 5) is False


# ── _get_metric_value ─────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_get_metric_value_unknown_metric():
    from app.alerting.threshold_checker import _get_metric_value

    mock_redis = AsyncMock()
    with patch("app.rate_limiter.service.get_redis", return_value=mock_redis):
        result = await _get_metric_value("unknown_metric", {"client_id": "abc"})
    assert result is None


@pytest.mark.asyncio
async def test_get_metric_value_tpd_no_client():
    from app.alerting.threshold_checker import _get_metric_value

    mock_redis = AsyncMock()
    with patch("app.rate_limiter.service.get_redis", return_value=mock_redis):
        result = await _get_metric_value("tpd_usage", {})  # no client_id → "*"
    assert result is None


@pytest.mark.asyncio
async def test_get_metric_value_tpd_returns_redis_value():
    from app.alerting.threshold_checker import _get_metric_value

    mock_redis = AsyncMock()
    mock_redis.get = AsyncMock(return_value="12345")
    with patch("app.rate_limiter.service.get_redis", return_value=mock_redis):
        result = await _get_metric_value("tpd_usage", {"client_id": "client-1"})
    assert result == 12345


@pytest.mark.asyncio
async def test_get_metric_value_rpm_returns_zero_when_missing():
    from app.alerting.threshold_checker import _get_metric_value

    mock_redis = AsyncMock()
    mock_redis.get = AsyncMock(return_value=None)
    with patch("app.rate_limiter.service.get_redis", return_value=mock_redis):
        result = await _get_metric_value("rpm_usage", {"client_id": "client-2"})
    assert result == 0


# ── Cooldown logic ────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_cooldown_prevents_refire():
    """Second evaluation within 300s must not call fire_alert again."""
    import app.alerting.threshold_checker as tc

    rule = {
        "id": "test-rule-cooldown",
        "name": "Test Rule",
        "severity": "high",
        "conditions": [{"field": "tpd_usage", "operator": "gt", "value": 100, "scope": {"client_id": "c1"}}],
    }

    mock_redis = AsyncMock()
    mock_redis.get = AsyncMock(return_value="999999")  # way above threshold

    fired_count = 0

    async def _fake_fire_alert(event_type, payload):
        nonlocal fired_count
        fired_count += 1

    with (
        patch("app.rate_limiter.service.get_redis", return_value=mock_redis),
        patch("app.alerting.service.fire_alert", side_effect=_fake_fire_alert),
    ):
        # Reset cooldown state for this rule
        tc._last_fired.pop(str(rule["id"]), None)

        await tc._evaluate_threshold_rule(rule)
        await tc._evaluate_threshold_rule(rule)  # second call within cooldown

    assert fired_count == 1, "fire_alert should only be called once within cooldown window"


@pytest.mark.asyncio
async def test_cooldown_fires_again_after_expiry():
    """After cooldown expires, fire_alert should be called again."""
    import app.alerting.threshold_checker as tc

    rule = {
        "id": "test-rule-expiry",
        "name": "Expiry Rule",
        "severity": "medium",
        "conditions": [{"field": "rpm_usage", "operator": "gte", "value": 50, "scope": {"client_id": "c2"}}],
    }

    mock_redis = AsyncMock()
    mock_redis.get = AsyncMock(return_value="60")  # above threshold

    fired_count = 0

    async def _fake_fire_alert(event_type, payload):
        nonlocal fired_count
        fired_count += 1

    with (
        patch("app.rate_limiter.service.get_redis", return_value=mock_redis),
        patch("app.alerting.service.fire_alert", side_effect=_fake_fire_alert),
    ):
        # Simulate expired cooldown by setting last fired well in the past
        tc._last_fired[str(rule["id"])] = time.monotonic() - 400  # 400s ago > 300s cooldown

        await tc._evaluate_threshold_rule(rule)

    assert fired_count == 1
