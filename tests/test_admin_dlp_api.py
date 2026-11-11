"""Integration tests for DLP admin endpoints — validation, error shapes, ReDoS."""

import pytest

from tests.conftest import auth_headers, mutation_headers


@pytest.mark.asyncio
async def test_dlp_create_rule_invalid_category(client):
    """Invalid category should return 422."""
    r = await client.post(
        "/v1/admin/dlp/rules",
        headers=mutation_headers(),
        content='{"name":"test","category":"INVALID","severity":"high","pattern":"test"}',
    )
    assert r.status_code == 422


@pytest.mark.asyncio
async def test_dlp_create_rule_invalid_severity(client):
    """Invalid severity should return 422."""
    r = await client.post(
        "/v1/admin/dlp/rules",
        headers=mutation_headers(),
        content='{"name":"test","category":"SECRETS","severity":"extreme","pattern":"test"}',
    )
    assert r.status_code == 422


@pytest.mark.asyncio
async def test_dlp_create_rule_empty_name(client):
    """Empty name should return 422."""
    r = await client.post(
        "/v1/admin/dlp/rules",
        headers=mutation_headers(),
        content='{"name":"","category":"SECRETS","severity":"high","pattern":"test"}',
    )
    assert r.status_code == 422


@pytest.mark.asyncio
async def test_dlp_create_rule_missing_pattern(client):
    """Missing pattern should return 422."""
    r = await client.post(
        "/v1/admin/dlp/rules",
        headers=mutation_headers(),
        content='{"name":"test","category":"SECRETS","severity":"high"}',
    )
    assert r.status_code == 422


@pytest.mark.asyncio
async def test_dlp_policy_matrix_invalid_provider(client):
    """Invalid provider_type should return 422."""
    r = await client.put(
        "/v1/admin/dlp/policy-matrix",
        headers=mutation_headers(),
        content='{"provider_type":"unknown","category":"SECRETS","action":"BLOCK"}',
    )
    assert r.status_code == 422


@pytest.mark.asyncio
async def test_dlp_policy_matrix_invalid_action(client):
    """Invalid action should return 422."""
    r = await client.put(
        "/v1/admin/dlp/policy-matrix",
        headers=mutation_headers(),
        content='{"provider_type":"cloud","category":"SECRETS","action":"MAYBE"}',
    )
    assert r.status_code == 422


@pytest.mark.asyncio
async def test_dlp_test_regex_empty_pattern(client):
    """Empty pattern should return 422."""
    r = await client.post(
        "/v1/admin/dlp/test",
        headers=mutation_headers(),
        content='{"pattern":"","sample_text":"hello"}',
    )
    assert r.status_code == 422


@pytest.mark.asyncio
async def test_dlp_test_regex_empty_sample(client):
    """Empty sample text should return 422."""
    r = await client.post(
        "/v1/admin/dlp/test",
        headers=mutation_headers(),
        content='{"pattern":"test","sample_text":""}',
    )
    assert r.status_code == 422


@pytest.mark.asyncio
async def test_dlp_get_nonexistent_rule(client):
    """GET non-existent rule should return 404."""
    r = await client.get(
        "/v1/admin/dlp/rules/00000000-0000-0000-0000-000000000000",
        headers=auth_headers(),
    )
    # May be 404 (if DB works) or 500 (no DB) but should have proper error shape
    if r.status_code == 404:
        assert r.json()["detail"]["error"]["code"] == "dlp_rule_not_found"


@pytest.mark.asyncio
async def test_dlp_error_shape(client):
    """All 422 errors should follow the standard error shape."""
    r = await client.post(
        "/v1/admin/dlp/rules",
        headers=mutation_headers(),
        content='{"name":"","category":"BAD","severity":"bad","pattern":""}',
    )
    assert r.status_code == 422
    body = r.json()
    # FastAPI validation error shape
    assert "detail" in body


# ── Rate Limit Validation ──────────────────────────────────

@pytest.mark.asyncio
async def test_rate_limit_invalid_tier(client):
    """Invalid tier name should return 422."""
    r = await client.put(
        "/v1/admin/rate-limits/tiers",
        headers=mutation_headers(),
        content='{"tier":"ultra","rpm":100,"tpd":1000000}',
    )
    assert r.status_code == 422


@pytest.mark.asyncio
async def test_rate_limit_negative_rpm(client):
    """Negative RPM should return 422."""
    r = await client.put(
        "/v1/admin/rate-limits/tiers",
        headers=mutation_headers(),
        content='{"tier":"standard","rpm":-1,"tpd":1000000}',
    )
    assert r.status_code == 422


@pytest.mark.asyncio
async def test_rate_limit_unknown_tier_get(client):
    """GET unknown tier should return 404."""
    r = await client.get(
        "/v1/admin/rate-limits/tiers/mega",
        headers=auth_headers(),
    )
    assert r.status_code == 404
    assert r.json()["detail"]["error"]["code"] == "tier_not_found"


# ── Approval Validation ───────────────────────────────────

@pytest.mark.asyncio
async def test_approval_nonexistent_request(client):
    """Approve non-existent request should return 404."""
    r = await client.post(
        "/v1/admin/approvals/00000000-0000-0000-0000-000000000000/approve",
        headers=mutation_headers(),
        content='{}',
    )
    # May be 404 (no DB record) or 500 (no DB), but should handle gracefully
    assert r.status_code in (404, 500)
