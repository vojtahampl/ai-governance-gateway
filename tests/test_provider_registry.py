"""Tests for provider registry — data residency tagging (F1)."""


import pytest

from tests.conftest import _mock_sso_user

# ---------------------------------------------------------------------------
# Helper — build client with mocked SSO dependency
# ---------------------------------------------------------------------------

def _make_client_with_role(app, roles):
    """Return an async HTTP client with get_current_user overridden to inject a mock SSO user."""
    from httpx import ASGITransport, AsyncClient

    from app.auth.sso import get_current_user

    mock_user = _mock_sso_user(roles=roles)

    async def _override():
        return mock_user

    app.dependency_overrides[get_current_user] = _override
    return AsyncClient(transport=ASGITransport(app=app, client=("127.0.0.1", 0)), base_url="http://test")


# ---------------------------------------------------------------------------
# Role-based access
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_provider_registry_list_accessible_by_admin(app):
    """gateway_admin can reach GET /v1/admin/providers (passes role check, may 500 on DB)."""
    async with _make_client_with_role(app, ["gateway_admin"]) as c:
        r = await c.get("/v1/admin/providers")
    # Not 403 (role check passes); DB absence causes 500 in test env — that's acceptable
    assert r.status_code != 403, f"Unexpected role rejection: {r.text}"


@pytest.mark.asyncio
async def test_provider_registry_list_accessible_by_viewer(app):
    """config_viewer can read provider registry (role check passes)."""
    async with _make_client_with_role(app, ["config_viewer"]) as c:
        r = await c.get("/v1/admin/providers")
    assert r.status_code != 403, f"Unexpected role rejection: {r.text}"


@pytest.mark.asyncio
async def test_export_providers_accessible_by_admin(app):
    """GET /v1/admin/providers/export is accessible to gateway_admin."""
    async with _make_client_with_role(app, ["gateway_admin"]) as c:
        r = await c.get("/v1/admin/providers/export")
    assert r.status_code != 403, f"Unexpected role rejection: {r.text}"


# ---------------------------------------------------------------------------
# PUT validation — invalid data_region / provider_type
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_update_provider_invalid_data_region(app):
    """PUT with invalid data_region must return 422."""
    async with _make_client_with_role(app, ["gateway_admin"]) as c:
        r = await c.put(
            "/v1/admin/providers/openai",
            headers={"X-Requested-With": "XMLHttpRequest", "Content-Type": "application/json"},
            content='{"data_region": "INVALID_REGION"}',
        )
    assert r.status_code == 422, f"Expected 422 for invalid data_region, got {r.status_code}: {r.text}"


@pytest.mark.asyncio
async def test_update_provider_invalid_provider_type(app):
    """PUT with invalid provider_type must return 422."""
    async with _make_client_with_role(app, ["gateway_admin"]) as c:
        r = await c.put(
            "/v1/admin/providers/openai",
            headers={"X-Requested-With": "XMLHttpRequest", "Content-Type": "application/json"},
            content='{"provider_type": "magic"}',
        )
    assert r.status_code == 422, f"Expected 422 for invalid provider_type, got {r.status_code}: {r.text}"


@pytest.mark.asyncio
async def test_update_provider_valid_data_region_values(app):
    """Valid data_region values pass validation (not 422, not 403)."""
    for region in ["EU", "US", "local", "unknown"]:
        async with _make_client_with_role(app, ["gateway_admin"]) as c:
            r = await c.put(
                "/v1/admin/providers/openai",
                headers={"X-Requested-With": "XMLHttpRequest", "Content-Type": "application/json"},
                content=f'{{"data_region": "{region}"}}',
            )
        # Not 422 (validation passes) and not 403 (role check passes); DB absence is OK
        assert r.status_code not in (422, 403), f"Region '{region}' unexpectedly rejected: {r.text}"


# ---------------------------------------------------------------------------
# AuditContext data_region field
# ---------------------------------------------------------------------------

def test_audit_context_has_data_region_field():
    """AuditContext dataclass must expose a data_region field defaulting to None."""
    from app.audit.service import AuditContext
    ctx = AuditContext(
        request_id="test-req",
        status="success",
        http_status=200,
        latency_ms=10,
    )
    assert hasattr(ctx, "data_region")
    assert ctx.data_region is None


def test_audit_context_data_region_assignable():
    """data_region can be set to a region string."""
    from app.audit.service import AuditContext
    ctx = AuditContext(
        request_id="test-req",
        status="success",
        http_status=200,
        latency_ms=10,
    )
    ctx.data_region = "EU"
    assert ctx.data_region == "EU"


def test_audit_record_model_has_data_region():
    """AuditRecord model must declare a data_region column."""
    from app.audit.models import AuditRecord
    assert hasattr(AuditRecord, "data_region")


def test_provider_registry_entry_model_exists():
    """ProviderRegistryEntry model must be importable with expected fields."""
    from app.admin_config.models import ProviderRegistryEntry
    assert hasattr(ProviderRegistryEntry, "provider_key")
    assert hasattr(ProviderRegistryEntry, "data_region")
    assert hasattr(ProviderRegistryEntry, "provider_type")
    assert hasattr(ProviderRegistryEntry, "hosting_entity")
    assert hasattr(ProviderRegistryEntry, "compliance_certs")


def test_provider_registry_entry_seed_provider_keys():
    """Migration seed data covers the 4 expected provider keys (inspected as constants)."""
    expected_keys = {"openai", "anthropic", "azure-openai", "ollama-local"}
    # Read migration directly to verify seed entries are present
    import pathlib
    migration = pathlib.Path(__file__).parent.parent / "migrations/versions/016_provider_registry.py"
    source = migration.read_text()
    for key in expected_keys:
        assert key in source, f"Seed provider '{key}' not found in migration 016"


def test_audit_record_write_passes_data_region():
    """write_audit_record must pass data_region from context to AuditRecord constructor."""
    import inspect

    import app.audit.service as svc_mod
    source = inspect.getsource(svc_mod.write_audit_record)
    assert "data_region=context.data_region" in source, (
        "write_audit_record must assign data_region from AuditContext to AuditRecord"
    )
