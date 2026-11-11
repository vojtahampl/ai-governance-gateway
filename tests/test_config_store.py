"""Tests for ConfigStore — TTL cache behavior."""

import pytest

from app.admin_config.config_store import ConfigStore


@pytest.mark.asyncio
async def test_cache_returns_cached_value():
    store = ConfigStore(ttl_seconds=10)
    call_count = 0

    async def loader():
        nonlocal call_count
        call_count += 1
        return ["data"]

    result1 = await store.get("key", loader)
    result2 = await store.get("key", loader)

    assert result1 == ["data"]
    assert result2 == ["data"]
    assert call_count == 1  # loader called only once


@pytest.mark.asyncio
async def test_cache_invalidation():
    store = ConfigStore(ttl_seconds=10)
    call_count = 0

    async def loader():
        nonlocal call_count
        call_count += 1
        return f"version_{call_count}"

    await store.get("key", loader)
    store.invalidate("key")
    result = await store.get("key", loader)

    assert result == "version_2"
    assert call_count == 2


@pytest.mark.asyncio
async def test_cache_invalidate_all():
    store = ConfigStore(ttl_seconds=10)

    async def loader_a():
        return "a"

    async def loader_b():
        return "b"

    await store.get("a", loader_a)
    await store.get("b", loader_b)
    store.invalidate_all()

    call_count = 0

    async def new_loader():
        nonlocal call_count
        call_count += 1
        return "new"

    await store.get("a", new_loader)
    await store.get("b", new_loader)
    assert call_count == 2


@pytest.mark.asyncio
async def test_force_refresh():
    store = ConfigStore(ttl_seconds=10)
    call_count = 0

    async def loader():
        nonlocal call_count
        call_count += 1
        return call_count

    await store.get("key", loader)
    result = await store.get("key", loader, force_refresh=True)

    assert result == 2
    assert call_count == 2


@pytest.mark.asyncio
async def test_different_keys_independent():
    store = ConfigStore(ttl_seconds=10)

    async def loader_a():
        return "value_a"

    async def loader_b():
        return "value_b"

    a = await store.get("a", loader_a)
    b = await store.get("b", loader_b)

    assert a == "value_a"
    assert b == "value_b"
