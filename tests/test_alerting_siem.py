"""Tests for SIEM alerting service — format_siem_event, severity mapping, CEF sanitization,
auth header injection, and retry logic."""

from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest

from app.alerting.service import _SEVERITY_MAP, _fire_alert_impl, format_siem_event
from app.api.v1.admin_alerting import VALID_EVENT_TYPES

# ---------------------------------------------------------------------------
# format_siem_event — JSON format
# ---------------------------------------------------------------------------

def test_format_siem_event_json_structure():
    result = format_siem_event("dlp_block_secrets", {"user": "alice", "matched": "api_key"}, fmt="json")
    assert isinstance(result, dict)
    assert result["event_type"] == "dlp_block_secrets"
    assert result["source"] == "ai-llm-gateway"
    assert result["source_version"] == "1.0.0"
    assert "timestamp" in result
    assert result["severity"] == "critical"
    assert result["category"] == "data-protection"
    assert result["details"] == {"user": "alice", "matched": "api_key"}


def test_format_siem_event_json_default_format():
    """format_siem_event defaults to JSON when fmt is omitted."""
    result = format_siem_event("auth_failure", {"reason": "invalid_api_key"})
    assert isinstance(result, dict)
    assert result["severity"] == "high"
    assert result["category"] == "authentication"


def test_format_siem_event_json_unknown_event():
    """Unknown event types fall back to generic severity."""
    result = format_siem_event("unknown_event", {}, fmt="json")
    assert isinstance(result, dict)
    assert result["severity"] == "medium"
    assert result["category"] == "custom-rule"


# ---------------------------------------------------------------------------
# format_siem_event — CEF format
# ---------------------------------------------------------------------------

def test_format_siem_event_cef_returns_string():
    result = format_siem_event("security_block", {"src_ip": "10.0.0.1"}, fmt="cef")
    assert isinstance(result, str)


def test_format_siem_event_cef_header():
    result = format_siem_event("security_block", {}, fmt="cef")
    assert result.startswith("CEF:0|AI-LLM-Gateway|Gateway|1.0.0|")


def test_format_siem_event_cef_contains_event_type():
    result = format_siem_event("auth_failure", {}, fmt="cef")
    assert "auth_failure" in result


def test_format_siem_event_cef_severity_numeric():
    """CEF severity for 'high' events should be 7."""
    result = format_siem_event("auth_failure", {}, fmt="cef")
    # CEF header: CEF:0|Vendor|Product|Version|SignatureID|Name|Severity|Extension
    parts = result.split("|")
    cef_severity = int(parts[6])
    assert cef_severity == 7


def test_format_siem_event_cef_sanitizes_pipe_in_value():
    """Pipe characters in payload values must be stripped in CEF output."""
    result = format_siem_event("config_change", {"reason": "pipe|test|value"}, fmt="cef")
    assert isinstance(result, str)
    # Count pipes — CEF header has exactly 7 pipes; extra pipes from values would corrupt it
    # After the extension (7th pipe), values must not contain pipes
    header_end = result.index("|", result.index("|", result.index("|", result.index("|", result.index("|", result.index("|", result.index("|") + 1) + 1) + 1) + 1) + 1) + 1)
    extension = result[header_end + 1:]
    assert "pipe|test|value" not in extension
    assert "pipetestvalue" in extension or "pipe" in extension  # sanitized form


def test_format_siem_event_cef_sanitizes_pipe_in_key():
    """Pipe characters in payload keys must be stripped in CEF output."""
    result = format_siem_event("config_change", {"ke|y": "value"}, fmt="cef")
    assert isinstance(result, str)
    # The key should not contain a pipe
    header_parts = result.split("|")
    assert len(header_parts) == 8  # CEF header always has exactly 8 pipe-separated fields


# ---------------------------------------------------------------------------
# Severity mapping
# ---------------------------------------------------------------------------

def test_severity_map_covers_all_valid_event_types():
    """Every event type in VALID_EVENT_TYPES should have an entry in _SEVERITY_MAP."""
    missing = [et for et in VALID_EVENT_TYPES if et not in _SEVERITY_MAP]
    assert missing == [], f"Missing severity map entries for: {missing}"


def test_severity_map_structure():
    """Each _SEVERITY_MAP entry must be a 3-tuple of (str, int, str)."""
    for event_type, entry in _SEVERITY_MAP.items():
        assert isinstance(entry, tuple), f"{event_type}: expected tuple, got {type(entry)}"
        assert len(entry) == 3, f"{event_type}: expected 3-tuple, got {len(entry)}-tuple"
        severity_label, cef_severity, category = entry
        assert isinstance(severity_label, str), f"{event_type}: severity_label must be str"
        assert isinstance(cef_severity, int), f"{event_type}: cef_severity must be int"
        assert isinstance(category, str), f"{event_type}: category must be str"
        assert 0 <= cef_severity <= 10, f"{event_type}: cef_severity must be 0-10, got {cef_severity}"


def test_severity_map_critical_for_secrets():
    label, cef_sev, category = _SEVERITY_MAP["dlp_block_secrets"]
    assert label == "critical"
    assert cef_sev == 9
    assert category == "data-protection"


def test_severity_map_auth_failure_is_high():
    label, cef_sev, category = _SEVERITY_MAP["auth_failure"]
    assert label == "high"
    assert cef_sev == 7
    assert category == "authentication"


def test_severity_map_config_change_is_low():
    label, cef_sev, category = _SEVERITY_MAP["config_change"]
    assert label == "low"
    assert cef_sev == 3
    assert category == "audit"


# ---------------------------------------------------------------------------
# Enhancement 1: Webhook Auth Header
# ---------------------------------------------------------------------------

def _make_config(auth_header=None, fmt="json"):
    """Build a minimal alerting config dict for testing."""
    return {
        "webhook_url": "https://siem.example.com/webhook",
        "enabled_events": ["dlp_block_secrets"],
        "format": fmt,
        "webhook_urls": {},
        "auth_header": auth_header,
    }


@pytest.mark.asyncio
async def test_fire_alert_impl_sends_auth_header():
    """When auth_header is configured, Authorization header is sent with the request."""
    config = _make_config(auth_header="Bearer sk-test-123")

    captured_headers = {}

    async def mock_post(url, **kwargs):
        captured_headers.update(kwargs.get("headers") or {})
        resp = MagicMock()
        resp.status_code = 200
        return resp

    mock_client = AsyncMock()
    mock_client.__aenter__ = AsyncMock(return_value=mock_client)
    mock_client.__aexit__ = AsyncMock(return_value=False)
    mock_client.post = mock_post

    with patch("app.alerting.service._get_alerting_config", AsyncMock(return_value=config)), \
         patch("app.alerting.service._last_fired", {}), \
         patch("httpx.AsyncClient", return_value=mock_client):
        await _fire_alert_impl("dlp_block_secrets", {"user": "alice"})

    assert captured_headers.get("Authorization") == "Bearer sk-test-123"


@pytest.mark.asyncio
async def test_fire_alert_impl_no_auth_header_when_not_configured():
    """When auth_header is not configured, no Authorization header is added."""
    config = _make_config(auth_header=None)

    captured_headers = {}

    async def mock_post(url, **kwargs):
        captured_headers.update(kwargs.get("headers") or {})
        resp = MagicMock()
        resp.status_code = 200
        return resp

    mock_client = AsyncMock()
    mock_client.__aenter__ = AsyncMock(return_value=mock_client)
    mock_client.__aexit__ = AsyncMock(return_value=False)
    mock_client.post = mock_post

    with patch("app.alerting.service._get_alerting_config", AsyncMock(return_value=config)), \
         patch("app.alerting.service._last_fired", {}), \
         patch("httpx.AsyncClient", return_value=mock_client):
        await _fire_alert_impl("dlp_block_secrets", {"user": "alice"})

    assert "Authorization" not in captured_headers


@pytest.mark.asyncio
async def test_fire_alert_impl_auth_header_in_cef_mode():
    """Auth header is also sent when format is CEF."""
    config = _make_config(auth_header="Bearer cef-token", fmt="cef")

    captured_headers = {}

    async def mock_post(url, **kwargs):
        captured_headers.update(kwargs.get("headers") or {})
        resp = MagicMock()
        resp.status_code = 200
        return resp

    mock_client = AsyncMock()
    mock_client.__aenter__ = AsyncMock(return_value=mock_client)
    mock_client.__aexit__ = AsyncMock(return_value=False)
    mock_client.post = mock_post

    with patch("app.alerting.service._get_alerting_config", AsyncMock(return_value=config)), \
         patch("app.alerting.service._last_fired", {}), \
         patch("httpx.AsyncClient", return_value=mock_client):
        await _fire_alert_impl("dlp_block_secrets", {"user": "alice"})

    assert captured_headers.get("Authorization") == "Bearer cef-token"
    # CEF mode also sets Content-Type
    assert captured_headers.get("Content-Type") == "text/plain"


def test_mask_auth_header_masks_value():
    """_mask_auth_header shows only first 6 chars to confirm the value is set."""
    from app.api.v1.admin_alerting import _mask_auth_header
    result = _mask_auth_header("Bearer sk-verylongsecrettoken")
    assert result == "Bearer..."
    assert "sk-" not in result  # secret part is hidden


def test_mask_auth_header_returns_none_for_empty():
    from app.api.v1.admin_alerting import _mask_auth_header
    assert _mask_auth_header(None) is None
    assert _mask_auth_header("") is None


def test_mask_auth_header_short_value():
    from app.api.v1.admin_alerting import _mask_auth_header
    assert _mask_auth_header("abc") == "***"


# ---------------------------------------------------------------------------
# Enhancement 2: Retry Logic
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_fire_alert_impl_retries_on_5xx():
    """On 5xx response, webhook is retried up to 3 total attempts."""
    config = _make_config()
    attempt_count = 0

    async def mock_post(url, **kwargs):
        nonlocal attempt_count
        attempt_count += 1
        resp = MagicMock()
        resp.status_code = 503
        return resp

    mock_client = AsyncMock()
    mock_client.__aenter__ = AsyncMock(return_value=mock_client)
    mock_client.__aexit__ = AsyncMock(return_value=False)
    mock_client.post = mock_post

    with patch("app.alerting.service._get_alerting_config", AsyncMock(return_value=config)), \
         patch("app.alerting.service._last_fired", {}), \
         patch("asyncio.sleep", AsyncMock()), \
         patch("httpx.AsyncClient", return_value=mock_client):
        await _fire_alert_impl("dlp_block_secrets", {"user": "alice"})

    assert attempt_count == 3, f"Expected 3 attempts, got {attempt_count}"


@pytest.mark.asyncio
async def test_fire_alert_impl_no_retry_on_4xx():
    """On 4xx response, webhook is NOT retried (client error)."""
    config = _make_config()
    attempt_count = 0

    async def mock_post(url, **kwargs):
        nonlocal attempt_count
        attempt_count += 1
        resp = MagicMock()
        resp.status_code = 401
        return resp

    mock_client = AsyncMock()
    mock_client.__aenter__ = AsyncMock(return_value=mock_client)
    mock_client.__aexit__ = AsyncMock(return_value=False)
    mock_client.post = mock_post

    with patch("app.alerting.service._get_alerting_config", AsyncMock(return_value=config)), \
         patch("app.alerting.service._last_fired", {}), \
         patch("asyncio.sleep", AsyncMock()), \
         patch("httpx.AsyncClient", return_value=mock_client):
        await _fire_alert_impl("dlp_block_secrets", {"user": "alice"})

    assert attempt_count == 1, f"Expected 1 attempt (no retry on 4xx), got {attempt_count}"


@pytest.mark.asyncio
async def test_fire_alert_impl_retries_on_connection_error():
    """On connection error, webhook is retried up to 3 total attempts."""
    config = _make_config()
    attempt_count = 0

    async def mock_post(url, **kwargs):
        nonlocal attempt_count
        attempt_count += 1
        raise httpx.ConnectError("Connection refused")

    mock_client = AsyncMock()
    mock_client.__aenter__ = AsyncMock(return_value=mock_client)
    mock_client.__aexit__ = AsyncMock(return_value=False)
    mock_client.post = mock_post

    with patch("app.alerting.service._get_alerting_config", AsyncMock(return_value=config)), \
         patch("app.alerting.service._last_fired", {}), \
         patch("asyncio.sleep", AsyncMock()), \
         patch("httpx.AsyncClient", return_value=mock_client):
        await _fire_alert_impl("dlp_block_secrets", {"user": "alice"})

    assert attempt_count == 3, f"Expected 3 attempts on connection error, got {attempt_count}"


@pytest.mark.asyncio
async def test_fire_alert_impl_retries_on_timeout():
    """On timeout, webhook is retried up to 3 total attempts."""
    config = _make_config()
    attempt_count = 0

    async def mock_post(url, **kwargs):
        nonlocal attempt_count
        attempt_count += 1
        raise httpx.TimeoutException("Request timed out")

    mock_client = AsyncMock()
    mock_client.__aenter__ = AsyncMock(return_value=mock_client)
    mock_client.__aexit__ = AsyncMock(return_value=False)
    mock_client.post = mock_post

    with patch("app.alerting.service._get_alerting_config", AsyncMock(return_value=config)), \
         patch("app.alerting.service._last_fired", {}), \
         patch("asyncio.sleep", AsyncMock()), \
         patch("httpx.AsyncClient", return_value=mock_client):
        await _fire_alert_impl("dlp_block_secrets", {"user": "alice"})

    assert attempt_count == 3, f"Expected 3 attempts on timeout, got {attempt_count}"


@pytest.mark.asyncio
async def test_fire_alert_impl_succeeds_on_second_attempt():
    """If the first attempt fails with 5xx but second succeeds, only 2 requests are made."""
    config = _make_config()
    attempt_count = 0

    async def mock_post(url, **kwargs):
        nonlocal attempt_count
        attempt_count += 1
        resp = MagicMock()
        resp.status_code = 503 if attempt_count == 1 else 200
        return resp

    mock_client = AsyncMock()
    mock_client.__aenter__ = AsyncMock(return_value=mock_client)
    mock_client.__aexit__ = AsyncMock(return_value=False)
    mock_client.post = mock_post

    sleep_calls = []

    async def mock_sleep(seconds):
        sleep_calls.append(seconds)

    with patch("app.alerting.service._get_alerting_config", AsyncMock(return_value=config)), \
         patch("app.alerting.service._last_fired", {}), \
         patch("asyncio.sleep", mock_sleep), \
         patch("httpx.AsyncClient", return_value=mock_client):
        await _fire_alert_impl("dlp_block_secrets", {"user": "alice"})

    assert attempt_count == 2, f"Expected 2 attempts, got {attempt_count}"
    # One sleep before retry (1s backoff for first retry)
    assert sleep_calls == [1]


@pytest.mark.asyncio
async def test_fire_alert_impl_retry_backoff_delays():
    """Retry delays are 1s then 3s (exponential backoff)."""
    config = _make_config()

    async def mock_post(url, **kwargs):
        raise httpx.ConnectError("refused")

    mock_client = AsyncMock()
    mock_client.__aenter__ = AsyncMock(return_value=mock_client)
    mock_client.__aexit__ = AsyncMock(return_value=False)
    mock_client.post = mock_post

    sleep_calls = []

    async def mock_sleep(seconds):
        sleep_calls.append(seconds)

    with patch("app.alerting.service._get_alerting_config", AsyncMock(return_value=config)), \
         patch("app.alerting.service._last_fired", {}), \
         patch("asyncio.sleep", mock_sleep), \
         patch("httpx.AsyncClient", return_value=mock_client):
        await _fire_alert_impl("dlp_block_secrets", {"user": "alice"})

    # Attempt 0: no sleep; attempt 1: sleep 1s; attempt 2: sleep 3s
    assert sleep_calls == [1, 3], f"Expected backoff delays [1, 3], got {sleep_calls}"


@pytest.mark.asyncio
async def test_fire_alert_impl_no_retry_on_unexpected_exception():
    """Unexpected exceptions (non-connection errors) do not trigger retries."""
    config = _make_config()
    attempt_count = 0

    async def mock_post(url, **kwargs):
        nonlocal attempt_count
        attempt_count += 1
        raise ValueError("Unexpected codec error")

    mock_client = AsyncMock()
    mock_client.__aenter__ = AsyncMock(return_value=mock_client)
    mock_client.__aexit__ = AsyncMock(return_value=False)
    mock_client.post = mock_post

    with patch("app.alerting.service._get_alerting_config", AsyncMock(return_value=config)), \
         patch("app.alerting.service._last_fired", {}), \
         patch("asyncio.sleep", AsyncMock()), \
         patch("httpx.AsyncClient", return_value=mock_client):
        await _fire_alert_impl("dlp_block_secrets", {"user": "alice"})

    assert attempt_count == 1, f"Unexpected exceptions should not be retried, got {attempt_count} attempts"
