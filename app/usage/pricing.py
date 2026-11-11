"""
Pricing engine — loads active model pricing from DB, calculates estimated costs.
Cache is populated on first use and invalidated via invalidate_pricing_cache().
"""
import logging
from decimal import Decimal

from sqlalchemy import select

from app.database import get_session_factory
from app.usage.models import LlmModelPricing

logger = logging.getLogger(__name__)

# {model: (input_price_per_1m, output_price_per_1m)}
_cache: dict[str, tuple[Decimal, Decimal]] | None = None


async def get_pricing() -> dict[str, tuple[Decimal, Decimal]]:
    global _cache
    if _cache is not None:
        return _cache
    try:
        async with get_session_factory()() as session:
            result = await session.execute(
                select(LlmModelPricing).where(LlmModelPricing.active_flag.is_(True))
            )
            rows = result.scalars().all()
            _cache = {r.model: (r.input_price_per_1m_tokens, r.output_price_per_1m_tokens) for r in rows}
            logger.debug("Loaded pricing for %d model(s)", len(_cache))
    except Exception as e:
        logger.warning("Failed to load pricing from DB (using empty cache): %s", e)
        _cache = {}
    return _cache


def invalidate_pricing_cache() -> None:
    global _cache
    _cache = None


def calculate_cost(
    model: str,
    input_tokens: int,
    output_tokens: int,
    pricing: dict[str, tuple[Decimal, Decimal]],
) -> tuple[Decimal | None, Decimal | None, Decimal | None]:
    if model not in pricing:
        return None, None, None
    input_price, output_price = pricing[model]
    input_cost = Decimal(input_tokens) / Decimal(1_000_000) * input_price
    output_cost = Decimal(output_tokens) / Decimal(1_000_000) * output_price
    return input_cost, output_cost, input_cost + output_cost
