"""Tests for CSRF middleware — X-Requested-With header enforcement."""

import pytest

from tests.conftest import auth_headers, mutation_headers


@pytest.mark.asyncio
async def test_csrf_blocks_post_without_header(client):
    """POST without X-Requested-With should be rejected with 403."""
    r = await client.post(
        "/v1/admin/dlp/seed",
        headers=auth_headers(),
    )
    assert r.status_code == 403
    assert r.json()["error"]["code"] == "csrf_rejected"


@pytest.mark.asyncio
async def test_csrf_allows_post_with_header(client):
    """POST with X-Requested-With should pass CSRF check (may fail on auth/db, but not CSRF)."""
    r = await client.post(
        "/v1/admin/dlp/seed",
        headers=mutation_headers(),
    )
    # Should NOT be 403 csrf_rejected — may be 500 (no DB) but not CSRF block
    if r.status_code == 403:
        assert r.json().get("error", {}).get("code") != "csrf_rejected"


@pytest.mark.asyncio
async def test_csrf_allows_get_without_header(client):
    """GET requests should not require X-Requested-With."""
    r = await client.get("/health")
    # Health may return various codes (200, 500) but never CSRF 403
    if r.status_code == 403:
        assert r.json().get("error", {}).get("code") != "csrf_rejected"


@pytest.mark.asyncio
async def test_csrf_exempts_chat_endpoint(client):
    """POST to /v1/chat/completions should bypass CSRF check."""
    r = await client.post(
        "/v1/chat/completions",
        headers={"Content-Type": "application/json"},
        content='{"model": "test", "messages": []}',
    )
    # Should not be 403 csrf_rejected — will be 401 (no API key) or 422
    assert r.status_code != 403 or r.json().get("error", {}).get("code") != "csrf_rejected"


@pytest.mark.asyncio
async def test_csrf_blocks_patch_without_header(client):
    """PATCH without X-Requested-With should be rejected."""
    r = await client.patch(
        "/v1/admin/clients/00000000-0000-0000-0000-000000000000",
        headers={**auth_headers(), "Content-Type": "application/json"},
        content='{"active": true}',
    )
    assert r.status_code == 403
    assert r.json()["error"]["code"] == "csrf_rejected"


@pytest.mark.asyncio
async def test_csrf_blocks_delete_without_header(client):
    """DELETE without X-Requested-With should be rejected."""
    r = await client.delete(
        "/v1/admin/rate-limits/client-overrides/00000000-0000-0000-0000-000000000000",
        headers=auth_headers(),
    )
    assert r.status_code == 403
    assert r.json()["error"]["code"] == "csrf_rejected"
