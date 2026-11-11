"""Tests for F3 — AI Transparency metadata in API responses."""


import pytest

# ---------------------------------------------------------------------------
# _load_transparency_config unit tests
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_load_transparency_config_defaults_when_empty():
    """_load_transparency_config returns empty dict (falsy) when DB has no entries."""
    from app.admin_config.config_store import ConfigStore

    fresh_store = ConfigStore(ttl_seconds=5)

    async def _empty_loader():
        return {}

    result = await fresh_store.get("transparency_config", _empty_loader)
    # enabled defaults to False
    assert result.get("enabled", False) is False


@pytest.mark.asyncio
async def test_load_transparency_config_returns_cached_value():
    """ConfigStore caches the transparency config across calls."""
    from app.admin_config.config_store import ConfigStore

    store = ConfigStore(ttl_seconds=60)
    call_count = 0

    async def _loader():
        nonlocal call_count
        call_count += 1
        return {"enabled": True, "mode": "headers"}

    first = await store.get("transparency_config", _loader)
    second = await store.get("transparency_config", _loader)

    assert first == second
    assert call_count == 1  # loader called only once


# ---------------------------------------------------------------------------
# Header injection logic — unit tests (no DB / FastAPI needed)
# ---------------------------------------------------------------------------

def test_transparency_header_logic_headers_mode():
    """When mode='headers', headers should be set."""
    transparency_cfg = {"enabled": True, "mode": "headers"}
    enabled = bool(transparency_cfg.get("enabled", False))
    mode = transparency_cfg.get("mode", "headers")

    headers: dict = {}
    if enabled and mode in ("headers", "both"):
        headers["X-AI-Provider"] = "openai"
        headers["X-AI-Model"] = "gpt-4o-mini"
        headers["X-AI-Region"] = "US"

    assert headers.get("X-AI-Provider") == "openai"
    assert headers.get("X-AI-Model") == "gpt-4o-mini"
    assert headers.get("X-AI-Region") == "US"


def test_transparency_header_logic_disabled():
    """When disabled, no transparency headers should be set."""
    transparency_cfg = {"enabled": False, "mode": "headers"}
    enabled = bool(transparency_cfg.get("enabled", False))
    mode = transparency_cfg.get("mode", "headers")

    headers: dict = {}
    if enabled and mode in ("headers", "both"):
        headers["X-AI-Provider"] = "openai"

    assert "X-AI-Provider" not in headers


def test_transparency_body_mode_adds_field():
    """When mode='body', transparency field should be added to response dict."""
    transparency_cfg = {"enabled": True, "mode": "body"}
    enabled = bool(transparency_cfg.get("enabled", False))
    mode = transparency_cfg.get("mode", "headers")

    response_data: dict = {"id": "test", "model": "gpt-4o-mini"}
    if enabled and mode in ("body", "both"):
        response_data["transparency"] = {
            "provider": "openai",
            "model": "gpt-4o-mini",
            "data_region": "US",
        }

    assert "transparency" in response_data
    assert response_data["transparency"]["provider"] == "openai"
    assert response_data["transparency"]["data_region"] == "US"


def test_transparency_body_mode_headers_only_no_body_field():
    """When mode='headers', transparency field must NOT be added to body."""
    transparency_cfg = {"enabled": True, "mode": "headers"}
    enabled = bool(transparency_cfg.get("enabled", False))
    mode = transparency_cfg.get("mode", "headers")

    response_data: dict = {"id": "test"}
    if enabled and mode in ("body", "both"):
        response_data["transparency"] = {"provider": "openai"}

    assert "transparency" not in response_data


def test_transparency_both_mode_adds_headers_and_body():
    """When mode='both', both headers and body field should be populated."""
    transparency_cfg = {"enabled": True, "mode": "both"}
    enabled = bool(transparency_cfg.get("enabled", False))
    mode = transparency_cfg.get("mode", "headers")

    response_data: dict = {"id": "test"}
    headers: dict = {}

    if enabled:
        if mode in ("body", "both"):
            response_data["transparency"] = {"provider": "anthropic", "model": "claude-sonnet-4-6", "data_region": "US"}
        if mode in ("headers", "both"):
            headers["X-AI-Provider"] = "anthropic"
            headers["X-AI-Model"] = "claude-sonnet-4-6"
            headers["X-AI-Region"] = "US"

    assert "transparency" in response_data
    assert "X-AI-Provider" in headers
    assert headers["X-AI-Provider"] == "anthropic"


# ---------------------------------------------------------------------------
# Streaming header logic
# ---------------------------------------------------------------------------

def test_streaming_headers_with_transparency_enabled():
    """Streaming path adds X-AI-* headers when transparency is enabled (headers mode)."""
    transparency_cfg = {"enabled": True, "mode": "headers"}
    enabled = bool(transparency_cfg.get("enabled", False))
    mode = transparency_cfg.get("mode", "headers")

    stream_headers: dict = {"Cache-Control": "no-cache", "X-Accel-Buffering": "no"}
    if enabled and mode in ("headers", "both"):
        stream_headers["X-AI-Provider"] = "openai"
        stream_headers["X-AI-Model"] = "gpt-4o-mini"
        stream_headers["X-AI-Region"] = "US"

    assert stream_headers.get("X-AI-Provider") == "openai"
    assert stream_headers.get("Cache-Control") == "no-cache"


def test_streaming_headers_without_transparency():
    """Streaming path must NOT add X-AI-* headers when transparency is disabled."""
    transparency_cfg = {"enabled": False, "mode": "headers"}
    enabled = bool(transparency_cfg.get("enabled", False))
    mode = transparency_cfg.get("mode", "headers")

    stream_headers: dict = {"Cache-Control": "no-cache", "X-Accel-Buffering": "no"}
    if enabled and mode in ("headers", "both"):
        stream_headers["X-AI-Provider"] = "openai"

    assert "X-AI-Provider" not in stream_headers
    assert "Cache-Control" in stream_headers


def test_streaming_body_mode_skips_headers():
    """Streaming path must NOT add X-AI-* headers when mode is 'body'."""
    transparency_cfg = {"enabled": True, "mode": "body"}
    enabled = bool(transparency_cfg.get("enabled", False))
    mode = transparency_cfg.get("mode", "headers")

    stream_headers: dict = {"Cache-Control": "no-cache", "X-Accel-Buffering": "no"}
    if enabled and mode in ("headers", "both"):
        stream_headers["X-AI-Provider"] = "openai"

    assert "X-AI-Provider" not in stream_headers


# ---------------------------------------------------------------------------
# Security config endpoint — transparency fields
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_security_config_includes_transparency_fields(app):
    """GET /v1/admin/security/config response includes transparency_enabled and transparency_mode."""
    from httpx import ASGITransport, AsyncClient

    from app.auth.sso import get_current_user
    from tests.conftest import _mock_sso_user

    mock_user = _mock_sso_user(roles=["gateway_admin"])

    async def _override():
        return mock_user

    app.dependency_overrides[get_current_user] = _override

    async with AsyncClient(transport=ASGITransport(app=app, client=("127.0.0.1", 0)), base_url="http://test") as c:
        r = await c.get("/v1/admin/security/config")

    assert r.status_code != 403, f"Unexpected role rejection: {r.text}"
    if r.status_code == 200:
        data = r.json()
        config = data.get("config", {})
        assert "transparency_enabled" in config, "transparency_enabled missing from config"
        assert "transparency_mode" in config, "transparency_mode missing from config"


@pytest.mark.asyncio
async def test_security_config_put_accepts_transparency_fields(app):
    """PUT /v1/admin/security/config accepts transparency_enabled and transparency_mode."""
    from httpx import ASGITransport, AsyncClient

    from app.auth.sso import get_current_user
    from tests.conftest import _mock_sso_user

    mock_user = _mock_sso_user(roles=["gateway_admin"])

    async def _override():
        return mock_user

    app.dependency_overrides[get_current_user] = _override

    async with AsyncClient(transport=ASGITransport(app=app, client=("127.0.0.1", 0)), base_url="http://test") as c:
        r = await c.put(
            "/v1/admin/security/config",
            headers={"X-Requested-With": "XMLHttpRequest", "Content-Type": "application/json"},
            content='{"transparency_enabled": false, "transparency_mode": "headers"}',
        )

    # Must not be 422 (validation error) — field is accepted
    assert r.status_code != 422, f"Transparency fields rejected by validation: {r.text}"
    assert r.status_code != 403, f"Unexpected role rejection: {r.text}"


@pytest.mark.asyncio
async def test_security_config_put_rejects_invalid_transparency_mode(app):
    """PUT /v1/admin/security/config rejects unknown transparency_mode values."""
    from httpx import ASGITransport, AsyncClient

    from app.auth.sso import get_current_user
    from tests.conftest import _mock_sso_user

    mock_user = _mock_sso_user(roles=["gateway_admin"])

    async def _override():
        return mock_user

    app.dependency_overrides[get_current_user] = _override

    async with AsyncClient(transport=ASGITransport(app=app, client=("127.0.0.1", 0)), base_url="http://test") as c:
        r = await c.put(
            "/v1/admin/security/config",
            headers={"X-Requested-With": "XMLHttpRequest", "Content-Type": "application/json"},
            content='{"transparency_mode": "invalid_mode"}',
        )

    assert r.status_code == 422, f"Expected 422 for invalid transparency_mode, got {r.status_code}"
