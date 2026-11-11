"""
Usage recording — writes LlmUsageRecord after every LLM request.
Never raises: gateway response takes priority over observability.
"""
import logging
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone

from app.database import get_session_factory
from app.usage.models import LlmUsageRecord
from app.usage.pricing import calculate_cost, get_pricing

logger = logging.getLogger(__name__)


@dataclass
class UsageContext:
    request_id: str
    provider: str
    model: str
    input_tokens: int
    output_tokens: int
    total_tokens: int
    latency_ms: int | None = None
    response_status: str = "success"
    timestamp: datetime | None = None
    client_id: uuid.UUID | None = None
    user_email: str | None = None
    user_name: str | None = None


async def record_usage(ctx: UsageContext) -> None:
    """Persist a usage record. Silently logs and returns on any failure."""
    try:
        pricing = await get_pricing()
        input_cost, output_cost, total_cost = calculate_cost(
            ctx.model, ctx.input_tokens, ctx.output_tokens, pricing
        )
        ts = ctx.timestamp or datetime.now(timezone.utc)
        record = LlmUsageRecord(
            request_id=ctx.request_id,
            timestamp=ts,
            provider=ctx.provider,
            model=ctx.model,
            input_tokens=ctx.input_tokens,
            output_tokens=ctx.output_tokens,
            total_tokens=ctx.total_tokens,
            estimated_input_cost=input_cost,
            estimated_output_cost=output_cost,
            estimated_total_cost=total_cost,
            latency_ms=ctx.latency_ms,
            response_status=ctx.response_status,
            client_id=ctx.client_id,
            user_email=ctx.user_email,
            user_name=ctx.user_name,
        )
        async with get_session_factory()() as session:
            session.add(record)
            await session.commit()
    except Exception as e:
        logger.warning("Failed to record usage for request_id=%s (non-fatal): %s", ctx.request_id, e)
