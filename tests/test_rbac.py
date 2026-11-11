"""Tests for RBAC — role enforcement on admin endpoints."""

import pytest

from tests.conftest import auth_headers, mutation_headers

# ── DLP Endpoints ──────────────────────────────────────────

@pytest.mark.asyncio
async def test_dlp_rules_accessible_by_admin(client):
    """gateway_admin can list DLP rules."""
    r = await client.get("/v1/admin/dlp/rules", headers=auth_headers("admin@test.com"))
    # Should not be 403 — may be 500 (no DB) but role check passes
    assert r.status_code not in (403, ), f"Got 403: {r.text}"


@pytest.mark.asyncio
async def test_dlp_rules_accessible_by_dlp_admin(client):
    """dlp_admin can list DLP rules."""
    r = await client.get("/v1/admin/dlp/rules", headers=auth_headers("dlp@test.com"))
    assert r.status_code not in (403, ), f"Got 403: {r.text}"


@pytest.mark.asyncio
async def test_dlp_rules_accessible_by_viewer(client):
    """config_viewer can list DLP rules (read-only)."""
    r = await client.get("/v1/admin/dlp/rules", headers=auth_headers("viewer@test.com"))
    assert r.status_code not in (403, ), f"Got 403: {r.text}"


@pytest.mark.asyncio
async def test_dlp_rules_blocked_for_plain_user(client):
    """gateway_user without admin role cannot list DLP rules."""
    r = await client.get("/v1/admin/dlp/rules", headers=auth_headers("user@test.com"))
    assert r.status_code == 403
    assert r.json()["detail"]["error"]["code"] == "insufficient_role"


@pytest.mark.asyncio
async def test_dlp_create_blocked_for_viewer(client):
    """config_viewer cannot create DLP rules (mutation)."""
    r = await client.post(
        "/v1/admin/dlp/rules",
        headers=mutation_headers("viewer@test.com"),
        content='{"name":"test","category":"SECRETS","severity":"high","pattern":"test"}',
    )
    assert r.status_code == 403


@pytest.mark.asyncio
async def test_dlp_create_allowed_for_dlp_admin(client):
    """dlp_admin can create DLP rules."""
    r = await client.post(
        "/v1/admin/dlp/rules",
        headers=mutation_headers("dlp@test.com"),
        content='{"name":"test","category":"SECRETS","severity":"high","pattern":"test"}',
    )
    # Should pass role check (may fail on DB but not 403)
    assert r.status_code not in (403, ), f"Got 403: {r.text}"


# ── Rate Limit Endpoints ───────────────────────────────────

@pytest.mark.asyncio
async def test_rate_limits_accessible_by_rate_limit_admin(client):
    """rate_limit_admin can list tiers."""
    r = await client.get("/v1/admin/rate-limits/tiers", headers=auth_headers("ratelimit@test.com"))
    assert r.status_code not in (403, ), f"Got 403: {r.text}"


@pytest.mark.asyncio
async def test_rate_limit_mutation_blocked_for_viewer(client):
    """config_viewer cannot upsert tier."""
    r = await client.put(
        "/v1/admin/rate-limits/tiers",
        headers=mutation_headers("viewer@test.com"),
        content='{"tier":"standard","rpm":100,"tpd":1000000}',
    )
    assert r.status_code == 403


@pytest.mark.asyncio
async def test_rate_limit_mutation_blocked_for_dlp_admin(client):
    """dlp_admin cannot modify rate limits."""
    r = await client.put(
        "/v1/admin/rate-limits/tiers",
        headers=mutation_headers("dlp@test.com"),
        content='{"tier":"standard","rpm":100,"tpd":1000000}',
    )
    assert r.status_code == 403


# ── Audit Log ──────────────────────────────────────────────

@pytest.mark.asyncio
async def test_audit_log_accessible_by_viewer(client):
    """config_viewer can read audit log."""
    r = await client.get("/v1/admin/audit/config-changes", headers=auth_headers("viewer@test.com"))
    assert r.status_code not in (403, ), f"Got 403: {r.text}"


@pytest.mark.asyncio
async def test_audit_log_blocked_for_plain_user(client):
    """gateway_user cannot read audit log."""
    r = await client.get("/v1/admin/audit/config-changes", headers=auth_headers("user@test.com"))
    assert r.status_code == 403


# ── Config Status ──────────────────────────────────────────

@pytest.mark.asyncio
async def test_config_status_accessible_by_viewer(client):
    """config_viewer can read config status."""
    r = await client.get("/v1/admin/config/status", headers=auth_headers("viewer@test.com"))
    assert r.status_code not in (403, ), f"Got 403: {r.text}"


# ── Approvals ──────────────────────────────────────────────

@pytest.mark.asyncio
async def test_approvals_accessible_by_all_admins(client):
    """All admin sub-roles can list approval requests."""
    for email in ["admin@test.com", "dlp@test.com", "ratelimit@test.com", "viewer@test.com"]:
        r = await client.get("/v1/admin/approvals", headers=auth_headers(email))
        assert r.status_code != 403, f"Got 403 for {email}: {r.json()}"


@pytest.mark.asyncio
async def test_approval_review_requires_gateway_admin(client):
    """Only gateway_admin can approve/reject requests."""
    r = await client.post(
        "/v1/admin/approvals/00000000-0000-0000-0000-000000000000/approve",
        headers=mutation_headers("dlp@test.com"),
        content='{}',
    )
    assert r.status_code == 403


# ── Dashboard ──────────────────────────────────────────────

@pytest.mark.asyncio
async def test_dashboard_accessible_by_viewer(client):
    """config_viewer can read dashboard."""
    r = await client.get("/v1/admin/dashboard/summary", headers=auth_headers("viewer@test.com"))
    assert r.status_code not in (403, ), f"Got 403: {r.text}"


@pytest.mark.asyncio
async def test_dashboard_blocked_for_plain_user(client):
    """gateway_user cannot access dashboard."""
    r = await client.get("/v1/admin/dashboard/summary", headers=auth_headers("user@test.com"))
    assert r.status_code == 403


# ── Clients (gateway_admin only) ──────────────────────────

@pytest.mark.asyncio
async def test_clients_blocked_for_dlp_admin(client):
    """dlp_admin cannot list clients (sensitive, gateway_admin only)."""
    r = await client.get("/v1/admin/clients", headers=auth_headers("dlp@test.com"))
    assert r.status_code == 403
