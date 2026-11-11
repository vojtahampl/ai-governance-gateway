import logging
from datetime import datetime, timedelta, timezone

import redis.asyncio as aioredis

from app.config.settings import get_settings
from app.exceptions import RateLimitError

logger = logging.getLogger(__name__)

_redis: aioredis.Redis | None = None


def get_redis() -> aioredis.Redis:
    global _redis
    if _redis is None:
        settings = get_settings()
        _redis = aioredis.from_url(settings.redis_url, decode_responses=True)
    return _redis


def _seconds_until_midnight_utc() -> int:
    now = datetime.now(timezone.utc)
    midnight = (now + timedelta(days=1)).replace(hour=0, minute=0, second=0, microsecond=0)
    return int((midnight - now).total_seconds())


async def _get_effective_limits(client_id: str, tier: str) -> tuple[int, int]:
    """
    Return (rpm, tpd) for a client+tier. Priority: client override → tier DB → tier env.
    """
    from app.admin_config.config_store import get_config_store

    store = get_config_store()

    # 1. Check per-client override
    async def _load_client():
        try:
            import uuid as _uuid

            from sqlalchemy import select

            from app.admin_config.models import RateLimitClientOverride
            from app.database import get_session_factory

            async with get_session_factory()() as db:
                result = await db.execute(
                    select(RateLimitClientOverride).where(
                        RateLimitClientOverride.client_id == _uuid.UUID(client_id),
                        RateLimitClientOverride.tenant_id.is_(None),
                    )
                )
                row = result.scalar_one_or_none()
                if row:
                    return (row.rpm, row.tpd)
        except Exception as e:
            logger.warning("DB lookup for client override %s failed: %s", client_id, e)
        return None

    client_override = await store.get(f"rate_limit_client:{client_id}", _load_client)

    # 2. Get tier config (DB or env)
    async def _load_tier():
        try:
            from sqlalchemy import select

            from app.admin_config.models import RateLimitTierConfig
            from app.database import get_session_factory

            async with get_session_factory()() as db:
                result = await db.execute(
                    select(RateLimitTierConfig).where(
                        RateLimitTierConfig.tier == tier,
                        RateLimitTierConfig.tenant_id.is_(None),
                    )
                )
                row = result.scalar_one_or_none()
                if row:
                    return (row.rpm, row.tpd)
        except Exception as e:
            logger.warning("DB lookup for rate limit tier %s failed — using env: %s", tier, e)
        return None

    tier_config = await store.get(f"rate_limit_tier:{tier}", _load_tier)

    settings = get_settings()
    tier_rpm = tier_config[0] if tier_config else settings.get_rpm_for_tier(tier)
    tier_tpd = tier_config[1] if tier_config else settings.get_tpd_for_tier(tier)

    # Client override: None means "use tier default"
    if client_override:
        rpm = client_override[0] if client_override[0] is not None else tier_rpm
        tpd = client_override[1] if client_override[1] is not None else tier_tpd
        return (rpm, tpd)

    return (tier_rpm, tier_tpd)


async def check_and_increment_rpm(client_id: str, tier: str) -> None:
    """
    Check per-minute request rate limit and increment counter.
    Raises RateLimitError if limit exceeded.
    Fails open (allows request) if Redis is unavailable.
    """
    settings = get_settings()
    rpm, _tpd = await _get_effective_limits(client_id, tier)
    limit = rpm
    key = f"ratelimit:{client_id}:rpm"

    try:
        redis = get_redis()
        count = await redis.incr(key)
        if count == 1:
            await redis.expire(key, 60)
        if count > limit:
            ttl = await redis.ttl(key)
            from app.alerting.service import fire_alert
            await fire_alert("rate_limit_exhaustion", {"client_id": client_id, "tier": tier, "limit_type": "rpm"})
            raise RateLimitError(
                retry_after_seconds=max(ttl, 1),
                message="Request rate limit exceeded",
            )
    except RateLimitError:
        raise
    except Exception as e:
        if settings.rate_limit_fail_mode == "closed":
            logger.error("Redis unavailable for RPM rate limiting — failing closed: %s", e)
            raise RateLimitError(retry_after_seconds=30, message="Rate limiting unavailable — request denied (fail-closed mode)")
        logger.error("Redis unavailable for RPM rate limiting — failing open: %s", e)


async def check_tpd_budget(client_id: str, tier: str) -> None:
    """
    Pre-call check: reject if daily token budget is already exhausted.
    Does NOT increment — call increment_tpd() after the provider responds.
    Fails open if Redis is unavailable.
    """
    settings = get_settings()
    _rpm, tpd = await _get_effective_limits(client_id, tier)
    limit = tpd
    warn_threshold = getattr(settings, "rate_limit_tpd_warn_threshold", 0.80)
    key = f"ratelimit:{client_id}:tpd"

    try:
        redis = get_redis()
        raw = await redis.get(key)
        current = int(raw) if raw else 0

        if current >= limit:
            ttl_seconds = _seconds_until_midnight_utc()
            from app.alerting.service import fire_alert
            await fire_alert("rate_limit_exhaustion", {"client_id": client_id, "tier": tier, "limit_type": "tpd"})
            raise RateLimitError(
                retry_after_seconds=ttl_seconds,
                message="Daily token quota exhausted",
            )

        # Warn at 80% usage
        if current >= limit * warn_threshold:
            logger.warning(
                "Client %s has used %.0f%% of daily token quota (%d/%d)",
                client_id, (current / limit) * 100, current, limit,
            )
    except RateLimitError:
        raise
    except Exception as e:
        if settings.rate_limit_fail_mode == "closed":
            logger.error("Redis unavailable for TPD budget check — failing closed: %s", e)
            raise RateLimitError(retry_after_seconds=30, message="Rate limiting unavailable — request denied (fail-closed mode)")
        logger.error("Redis unavailable for TPD budget check — failing open: %s", e)


async def increment_tpd(client_id: str, tokens_used: int) -> None:
    """
    Post-call: increment daily token counter by the actual tokens consumed.
    Fails open if Redis is unavailable.
    """
    key = f"ratelimit:{client_id}:tpd"

    try:
        redis = get_redis()
        count = await redis.incrby(key, tokens_used)
        if count == tokens_used:
            # First increment of the day — set TTL to midnight UTC
            await redis.expire(key, _seconds_until_midnight_utc())
    except Exception as e:
        logger.error("Redis unavailable for TPD increment — failing open: %s", e)

# ---------------------------------------------------------------------------
# Rezervace tokenoveho rozpoctu
# ---------------------------------------------------------------------------

#: Hrube prevodni cislo znak -> token. Zalezi na modelu i jazyku, takze je to
#: zamerne odhad, ne mereni; rezervace se po odpovedi dorovna na skutecnost.
_CHARS_PER_TOKEN = 4

#: Kolik tokenu odpovedi se rezervuje, kdyz klient `max_tokens` neposle.
DEFAULT_COMPLETION_ESTIMATE = 1024


def estimate_request_tokens(messages: list, max_tokens: int | None = None) -> int:
    """Odhadne, kolik tokenu pozadavek spotrebuje (prompt + odpoved)."""
    chars = 0
    for msg in messages:
        content = getattr(msg, "content", None)
        if content is None and isinstance(msg, dict):
            content = msg.get("content", "")
        chars += len(content or "")
    prompt_estimate = chars // _CHARS_PER_TOKEN
    return prompt_estimate + (max_tokens or DEFAULT_COMPLETION_ESTIMATE)


class TpdReservation:
    """Rezervace denniho tokenoveho rozpoctu, ktera se po odpovedi dorovna.

    Drive se rozpocet pred volanim jen CETL (`check_tpd_budget`) a inkrementoval
    az po odpovedi (`increment_tpd`). N soubeznych pozadavku tedy proslo kontrolou
    nad tymtez stavem a limit prekrocily spolecne — u realnych placenych uctu je
    to prima penezni skoda, ne jen nedodrzena politika.

    Rezervace zvysi pocitadlo PRED volanim provideru a `settle()` ho dorovna na
    skutecnou spotrebu. `release()` rezervaci vrati, kdyz k volani vubec nedoslo.
    Obe operace jsou idempotentni, aby soubeh zavolani navic nic nerozbil.
    """

    def __init__(self, client_id: str, estimate: int) -> None:
        self.client_id = client_id
        self.estimate = max(0, estimate)
        self.reserved = 0
        self._closed = False

    @property
    def key(self) -> str:
        return f"ratelimit:{self.client_id}:tpd"

    async def reserve(self, tier: str) -> None:
        """Zarezervuje odhad. Pri prekroceni limitu rezervaci vrati a odmitne."""
        settings = get_settings()
        _rpm, limit = await _get_effective_limits(self.client_id, tier)

        try:
            redis = get_redis()
            new_total = await redis.incrby(self.key, self.estimate)
            if new_total == self.estimate:
                # Prvni rezervace dne — nastavit expiraci na pulnoc UTC
                await redis.expire(self.key, _seconds_until_midnight_utc())

            if new_total > limit:
                # Vratit, co jsme si vzali, aby odmitnuty pozadavek rozpocet nekrátil
                await redis.incrby(self.key, -self.estimate)
                self._closed = True
                from app.alerting.service import fire_alert
                await fire_alert(
                    "rate_limit_exhaustion",
                    {"client_id": self.client_id, "tier": tier, "limit_type": "tpd"},
                )
                raise RateLimitError(
                    retry_after_seconds=_seconds_until_midnight_utc(),
                    message="Daily token quota exhausted",
                )

            self.reserved = self.estimate

            warn_threshold = getattr(settings, "rate_limit_tpd_warn_threshold", 0.80)
            if new_total >= limit * warn_threshold:
                logger.warning(
                    "Client %s has used %.0f%% of daily token quota (%d/%d)",
                    self.client_id, (new_total / limit) * 100, new_total, limit,
                )
        except RateLimitError:
            raise
        except Exception as e:
            if settings.rate_limit_fail_mode == "closed":
                logger.error("Redis unavailable for TPD reservation — failing closed: %s", e)
                raise RateLimitError(
                    retry_after_seconds=30,
                    message="Rate limiting unavailable — request denied (fail-closed mode)",
                ) from e
            logger.error("Redis unavailable for TPD reservation — failing open: %s", e)
            self._closed = True

    async def settle(self, actual_tokens: int) -> None:
        """Dorovna rezervaci na skutecnou spotrebu."""
        if self._closed:
            return
        self._closed = True
        delta = int(actual_tokens) - self.reserved
        if delta == 0:
            return
        try:
            redis = get_redis()
            await redis.incrby(self.key, delta)
        except Exception as e:
            logger.error("Redis unavailable for TPD settlement — failing open: %s", e)

    async def release(self) -> None:
        """Vrati celou rezervaci (volani se neuskutecnilo)."""
        await self.settle(0)
