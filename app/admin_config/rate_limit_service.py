"""Rate limit configuration business logic — tier config CRUD, effective lookups."""

import logging
import uuid

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.admin_config.config_store import get_config_store
from app.admin_config.models import ConfigChangeLog, RateLimitClientOverride, RateLimitTierConfig

logger = logging.getLogger(__name__)

VALID_TIERS = {"restricted", "standard", "premium"}


async def _log_change(
    db: AsyncSession,
    *,
    entity_type: str,
    entity_id: uuid.UUID,
    action: str,
    admin_user_id: str,
    changes: dict,
    reason: str | None = None,
) -> None:
    db.add(ConfigChangeLog(
        entity_type=entity_type,
        entity_id=entity_id,
        action=action,
        admin_user_id=admin_user_id,
        changes=changes,
        reason=reason,
    ))


async def list_tier_configs(db: AsyncSession) -> list[RateLimitTierConfig]:
    result = await db.execute(
        select(RateLimitTierConfig).order_by(RateLimitTierConfig.tier)
    )
    return list(result.scalars().all())


async def get_tier_config(db: AsyncSession, tier: str) -> RateLimitTierConfig | None:
    result = await db.execute(
        select(RateLimitTierConfig).where(
            RateLimitTierConfig.tier == tier,
            RateLimitTierConfig.tenant_id.is_(None),
        )
    )
    return result.scalar_one_or_none()


async def upsert_tier_config(
    db: AsyncSession,
    *,
    tier: str,
    rpm: int,
    tpd: int,
    admin_email: str,
    reason: str | None = None,
) -> RateLimitTierConfig:
    existing = await get_tier_config(db, tier)

    if existing:
        changes: dict[str, dict] = {}
        if existing.rpm != rpm:
            changes["rpm"] = {"old": existing.rpm, "new": rpm}
            existing.rpm = rpm
        if existing.tpd != tpd:
            changes["tpd"] = {"old": existing.tpd, "new": tpd}
            existing.tpd = tpd

        if changes:
            await _log_change(
                db,
                entity_type="rate_limit_tier",
                entity_id=existing.id,
                action="update",
                admin_user_id=admin_email,
                changes=changes,
                reason=reason,
            )
            await db.commit()
            await db.refresh(existing)
            get_config_store().invalidate(f"rate_limit_tier:{tier}")
            logger.info("rate_limit_tier_updated", extra={"event": "rate_limit_tier_updated", "tier": tier})

        return existing

    config = RateLimitTierConfig(tier=tier, rpm=rpm, tpd=tpd)
    db.add(config)
    await db.flush()

    await _log_change(
        db,
        entity_type="rate_limit_tier",
        entity_id=config.id,
        action="create",
        admin_user_id=admin_email,
        changes={"tier": tier, "rpm": rpm, "tpd": tpd},
        reason=reason,
    )
    await db.commit()
    await db.refresh(config)

    get_config_store().invalidate(f"rate_limit_tier:{tier}")
    logger.info("rate_limit_tier_created", extra={"event": "rate_limit_tier_created", "tier": tier})
    return config


# ---------------------------------------------------------------------------
# Client Overrides
# ---------------------------------------------------------------------------

async def list_client_overrides(db: AsyncSession) -> list[RateLimitClientOverride]:
    result = await db.execute(
        select(RateLimitClientOverride)
        .where(RateLimitClientOverride.tenant_id.is_(None))
        .order_by(RateLimitClientOverride.created_at.desc())
    )
    return list(result.scalars().all())


async def get_client_override(db: AsyncSession, client_id: uuid.UUID) -> RateLimitClientOverride | None:
    result = await db.execute(
        select(RateLimitClientOverride).where(
            RateLimitClientOverride.client_id == client_id,
            RateLimitClientOverride.tenant_id.is_(None),
        )
    )
    return result.scalar_one_or_none()


async def upsert_client_override(
    db: AsyncSession,
    *,
    client_id: uuid.UUID,
    rpm: int | None,
    tpd: int | None,
    reason: str | None,
    admin_email: str,
) -> RateLimitClientOverride:
    existing = await get_client_override(db, client_id)

    if existing:
        changes: dict[str, dict] = {}
        for field, new_val in [("rpm", rpm), ("tpd", tpd), ("reason", reason)]:
            old_val = getattr(existing, field)
            if new_val != old_val:
                changes[field] = {"old": old_val, "new": new_val}
                setattr(existing, field, new_val)

        if changes:
            await _log_change(
                db,
                entity_type="rate_limit_client_override",
                entity_id=existing.id,
                action="update",
                admin_user_id=admin_email,
                changes=changes,
            )
            await db.commit()
            await db.refresh(existing)
            get_config_store().invalidate(f"rate_limit_client:{client_id}")
            logger.info("rate_limit_client_override_updated", extra={"event": "rate_limit_client_override_updated", "client_id": str(client_id)})
        return existing

    override = RateLimitClientOverride(client_id=client_id, rpm=rpm, tpd=tpd, reason=reason)
    db.add(override)
    await db.flush()

    await _log_change(
        db,
        entity_type="rate_limit_client_override",
        entity_id=override.id,
        action="create",
        admin_user_id=admin_email,
        changes={"client_id": str(client_id), "rpm": rpm, "tpd": tpd, "reason": reason},
    )
    await db.commit()
    await db.refresh(override)

    get_config_store().invalidate(f"rate_limit_client:{client_id}")
    logger.info("rate_limit_client_override_created", extra={"event": "rate_limit_client_override_created", "client_id": str(client_id)})
    return override


async def delete_client_override(
    db: AsyncSession, client_id: uuid.UUID, *, admin_email: str,
) -> bool:
    existing = await get_client_override(db, client_id)
    if not existing:
        return False

    await _log_change(
        db,
        entity_type="rate_limit_client_override",
        entity_id=existing.id,
        action="delete",
        admin_user_id=admin_email,
        changes={"client_id": str(client_id), "rpm": existing.rpm, "tpd": existing.tpd},
    )
    await db.delete(existing)
    await db.commit()
    get_config_store().invalidate(f"rate_limit_client:{client_id}")
    logger.info("rate_limit_client_override_deleted", extra={"event": "rate_limit_client_override_deleted", "client_id": str(client_id)})
    return True


async def get_effective_tier_config(db: AsyncSession, tier: str) -> dict:
    """Return effective config for a tier: DB-first, env fallback."""
    db_config = await get_tier_config(db, tier)
    if db_config:
        return {
            "tier": tier,
            "rpm": db_config.rpm,
            "tpd": db_config.tpd,
            "source": "db",
        }

    from app.config.settings import get_settings
    settings = get_settings()
    return {
        "tier": tier,
        "rpm": settings.get_rpm_for_tier(tier),
        "tpd": settings.get_tpd_for_tier(tier),
        "source": "env",
    }
