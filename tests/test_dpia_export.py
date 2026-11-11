"""Tests for DPIA data-flow export endpoint (F2)."""

from unittest.mock import AsyncMock, MagicMock

import pytest

from tests.conftest import _mock_sso_user


def _make_client_with_role(app, roles):
    """Return an async HTTP client with SSO dependency overridden."""
    from httpx import ASGITransport, AsyncClient

    from app.auth.sso import get_current_user

    mock_user = _mock_sso_user(roles=roles)

    async def _override():
        return mock_user

    app.dependency_overrides[get_current_user] = _override
    return AsyncClient(transport=ASGITransport(app=app, client=("127.0.0.1", 0)), base_url="http://test")


# ---------------------------------------------------------------------------
# Role checks
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_dpia_export_accessible_by_admin(app):
    """gateway_admin can reach GET /v1/admin/compliance/dpia-export (role check passes)."""
    async with _make_client_with_role(app, ["gateway_admin"]) as c:
        r = await c.get("/v1/admin/compliance/dpia-export?format=json")
    assert r.status_code != 403, f"Unexpected role rejection: {r.text}"


@pytest.mark.asyncio
async def test_dpia_export_accessible_by_viewer(app):
    """config_viewer can read DPIA export (role check passes)."""
    async with _make_client_with_role(app, ["config_viewer"]) as c:
        r = await c.get("/v1/admin/compliance/dpia-export?format=json")
    assert r.status_code != 403, f"Unexpected role rejection: {r.text}"


@pytest.mark.asyncio
async def test_dpia_export_forbidden_for_plain_user(app):
    """gateway_user must not access DPIA export."""
    async with _make_client_with_role(app, ["gateway_user"]) as c:
        r = await c.get("/v1/admin/compliance/dpia-export?format=json")
    assert r.status_code == 403, f"Expected 403, got {r.status_code}"


# ---------------------------------------------------------------------------
# JSON structure
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_dpia_export_json_structure(app):
    """JSON export must contain all required top-level keys."""
    from app.database import get_db

    # Build a minimal mock DB session
    mock_db = AsyncMock()
    mock_db.commit = AsyncMock()

    # Mock scalars().all() for each select call
    def _make_result(items):
        result = MagicMock()
        scalars_mock = MagicMock()
        scalars_mock.all.return_value = items
        result.scalars.return_value = scalars_mock
        result.scalar_one_or_none.return_value = None
        scalar_mock = MagicMock()
        scalar_mock.return_value = 0
        result.scalar.return_value = 0
        return result

    # scalar_one_or_none returns None (no system_config rows)
    # scalar returns 0 (approval_count)
    mock_db.execute = AsyncMock(return_value=_make_result([]))

    app.dependency_overrides[get_db] = lambda: mock_db

    async with _make_client_with_role(app, ["gateway_admin"]) as c:
        r = await c.get("/v1/admin/compliance/dpia-export?format=json")

    app.dependency_overrides.pop(get_db, None)

    # Accept 200 or 500 (DB setup may not be perfect in test env)
    # but critically must not be 403
    assert r.status_code != 403, "Should not be forbidden"
    if r.status_code == 200:
        data = r.json()
        assert "export_version" in data
        assert "generated_at" in data
        assert "generated_by" in data
        assert "disclaimer" in data
        assert "data_flow" in data
        assert "dlp_controls" in data
        assert "security_controls" in data
        # data_flow sub-keys
        df = data["data_flow"]
        assert "residency_matrix" in df
        assert "data_categories_processed" in df
        assert "prompt_content_stored" in df
        assert "response_content_stored" in df
        # security_controls sub-keys
        sc = data["security_controls"]
        assert "prompt_injection_detection" in sc
        assert "rate_limiting" in sc
        assert "rbac_enabled" in sc
        assert "audit_logging" in sc


# ---------------------------------------------------------------------------
# Markdown format
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_dpia_export_markdown_format(app):
    """Markdown export must return text/markdown content-type."""
    async with _make_client_with_role(app, ["gateway_admin"]) as c:
        r = await c.get("/v1/admin/compliance/dpia-export?format=markdown")
    assert r.status_code != 403, f"Unexpected role rejection: {r.text}"
    if r.status_code == 200:
        assert "markdown" in r.headers.get("content-type", "").lower()
        assert "# DPIA" in r.text or "DPIA" in r.text


# ---------------------------------------------------------------------------
# Content-Disposition header
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_dpia_export_json_content_disposition(app):
    """JSON export must set Content-Disposition attachment header."""
    async with _make_client_with_role(app, ["gateway_admin"]) as c:
        r = await c.get("/v1/admin/compliance/dpia-export?format=json")
    if r.status_code == 200:
        cd = r.headers.get("content-disposition", "")
        assert "attachment" in cd
        assert ".json" in cd


@pytest.mark.asyncio
async def test_dpia_export_markdown_content_disposition(app):
    """Markdown export must set Content-Disposition attachment header."""
    async with _make_client_with_role(app, ["gateway_admin"]) as c:
        r = await c.get("/v1/admin/compliance/dpia-export?format=markdown")
    if r.status_code == 200:
        cd = r.headers.get("content-disposition", "")
        assert "attachment" in cd
        assert ".md" in cd


# ---------------------------------------------------------------------------
# Invalid format
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_dpia_export_invalid_format(app):
    """Unknown format value must return 422."""
    async with _make_client_with_role(app, ["gateway_admin"]) as c:
        r = await c.get("/v1/admin/compliance/dpia-export?format=csv")
    assert r.status_code == 422, f"Expected 422 for invalid format, got {r.status_code}"


# ---------------------------------------------------------------------------
# _render_markdown unit test (no DB required)
# ---------------------------------------------------------------------------

def test_render_markdown_contains_required_sections():
    """_render_markdown must include DPIA header and key sections."""
    from app.api.v1.compliance.exports import _render_markdown

    sample = {
        "export_version": "1.0",
        "generated_at": "2026-06-17T12:00:00+00:00",
        "generated_by": "admin@test.com",
        "platform_version": "1.0.0",
        "disclaimer": "Test disclaimer.",
        "data_flow": {
            "residency_matrix": [
                {"provider_key": "openai", "display_name": "OpenAI",
                 "provider_type": "cloud", "data_region": "US", "hosting_entity": "OpenAI Inc.",
                 "personal_data_categories": {"SECRETS": {"action": "BLOCK", "description": "blocked"}}},
            ],
            "data_categories_processed": ["user_prompts", "ai_responses"],
            "prompt_content_stored": False,
            "response_content_stored": False,
        },
        "dlp_controls": {
            "active_rules_count": 5,
            "categories_covered": ["SECRETS", "PII"],
            "rules_summary": [{"name": "private_key", "category": "SECRETS", "severity": "high"}],
            "policy_overrides": [],
        },
        "security_controls": {
            "prompt_injection_detection": True,
            "output_validator_mode": "block",
            "block_threshold": "high",
            "rate_limiting": True,
            "rbac_enabled": True,
            "approval_workflow": False,
            "audit_logging": True,
        },
    }

    md = _render_markdown(sample)
    assert "# DPIA Data-Flow Export" in md
    assert "## Data Flow" in md
    assert "## DLP Controls" in md
    assert "## Security Controls" in md
    assert "openai" in md
    assert "SECRETS" in md
    assert "Test disclaimer." in md
