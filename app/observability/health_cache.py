"""
In-memory health status cache for provider adapters.
Caps real provider health check calls to at most 1 per HEALTH_CACHE_TTL_SECONDS per adapter per pod.
See DECISION-003.
"""
from datetime import datetime, timezone

from app.adapters.base import ProviderAdapter, ProviderStatus

HEALTH_CACHE_TTL_SECONDS = 60

_cache: dict[str, tuple[ProviderStatus, datetime]] = {}


async def get_provider_status(name: str, adapter: ProviderAdapter) -> ProviderStatus:
    """Return cached status if fresh, otherwise refresh from the adapter."""
    cached = _cache.get(name)
    now = datetime.now(timezone.utc)

    if cached is not None:
        status, checked_at = cached
        if (now - checked_at).total_seconds() < HEALTH_CACHE_TTL_SECONDS:
            return status

    status = await adapter.health_check()
    _cache[name] = (status, now)
    return status


def invalidate_health_cache() -> None:
    _cache.clear()
