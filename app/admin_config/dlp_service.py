"""DLP configuration business logic — CRUD, seed, policy matrix, change logging."""

import logging
import uuid

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.engine import CursorResult
from sqlalchemy.ext.asyncio import AsyncSession

from app.admin_config.config_store import get_config_store
from app.admin_config.models import ConfigChangeLog, DlpPolicyOverride, DlpRule
from app.admin_config.regex_validator import validate_regex

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Change logging
# ---------------------------------------------------------------------------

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


# ---------------------------------------------------------------------------
# DLP Rules CRUD
# ---------------------------------------------------------------------------

async def list_dlp_rules(
    db: AsyncSession, *, enabled_only: bool = False,
) -> list[DlpRule]:
    stmt = select(DlpRule).order_by(DlpRule.category, DlpRule.name)
    if enabled_only:
        stmt = stmt.where(DlpRule.enabled.is_(True))
    result = await db.execute(stmt)
    return list(result.scalars().all())


async def get_dlp_rule(db: AsyncSession, rule_id: uuid.UUID) -> DlpRule | None:
    result = await db.execute(select(DlpRule).where(DlpRule.id == rule_id))
    return result.scalar_one_or_none()


async def create_dlp_rule(
    db: AsyncSession,
    *,
    name: str,
    category: str,
    severity: str,
    pattern: str,
    description: str | None,
    enabled: bool,
    admin_email: str,
    reason: str | None = None,
) -> DlpRule:
    # Validate regex (raises RegexValidationError on failure)
    validate_regex(pattern)

    rule = DlpRule(
        name=name,
        category=category,
        severity=severity,
        pattern=pattern,
        description=description,
        enabled=enabled,
        is_system=False,
    )
    db.add(rule)
    await db.flush()

    await _log_change(
        db,
        entity_type="dlp_rule",
        entity_id=rule.id,
        action="create",
        admin_user_id=admin_email,
        changes={
            "name": name,
            "category": category,
            "severity": severity,
            "pattern": pattern,
            "enabled": enabled,
        },
        reason=reason,
    )
    await db.commit()
    await db.refresh(rule)

    get_config_store().invalidate("dlp_rules")
    logger.info("dlp_rule_created", extra={"event": "dlp_rule_created", "rule_id": str(rule.id), "rule_name": name})
    return rule


async def update_dlp_rule(
    db: AsyncSession,
    rule_id: uuid.UUID,
    *,
    name: str | None = None,
    category: str | None = None,
    severity: str | None = None,
    pattern: str | None = None,
    description: str | None = None,
    enabled: bool | None = None,
    admin_email: str,
    reason: str | None = None,
) -> DlpRule:
    rule = await get_dlp_rule(db, rule_id)
    if rule is None:
        raise ValueError("dlp_rule_not_found")

    # Re-validate regex if pattern changes
    if pattern is not None:
        validate_regex(pattern)

    changes: dict[str, dict] = {}
    for field, new_val in [
        ("name", name), ("category", category), ("severity", severity),
        ("pattern", pattern), ("description", description), ("enabled", enabled),
    ]:
        if new_val is not None and getattr(rule, field) != new_val:
            changes[field] = {"old": getattr(rule, field), "new": new_val}
            setattr(rule, field, new_val)

    if not changes:
        return rule

    await _log_change(
        db,
        entity_type="dlp_rule",
        entity_id=rule.id,
        action="update",
        admin_user_id=admin_email,
        changes=changes,
        reason=reason,
    )
    await db.commit()
    await db.refresh(rule)

    get_config_store().invalidate("dlp_rules")
    logger.info("dlp_rule_updated", extra={"event": "dlp_rule_updated", "rule_id": str(rule.id), "changes": list(changes.keys())})
    return rule


# ---------------------------------------------------------------------------
# DLP Policy Matrix
# ---------------------------------------------------------------------------

async def get_dlp_policy_matrix(db: AsyncSession) -> list[DlpPolicyOverride]:
    result = await db.execute(
        select(DlpPolicyOverride).order_by(
            DlpPolicyOverride.provider_type, DlpPolicyOverride.category
        )
    )
    return list(result.scalars().all())


async def upsert_dlp_policy_override(
    db: AsyncSession,
    *,
    provider_type: str,
    category: str,
    action: str,
    admin_email: str,
    reason: str | None = None,
) -> DlpPolicyOverride:
    # Check if exists
    result = await db.execute(
        select(DlpPolicyOverride).where(
            DlpPolicyOverride.provider_type == provider_type,
            DlpPolicyOverride.category == category,
            DlpPolicyOverride.tenant_id.is_(None),
        )
    )
    existing = result.scalar_one_or_none()

    if existing:
        old_action = existing.action
        existing.action = action
        await _log_change(
            db,
            entity_type="dlp_policy_override",
            entity_id=existing.id,
            action="update",
            admin_user_id=admin_email,
            changes={"action": {"old": old_action, "new": action}},
            reason=reason,
        )
        await db.commit()
        await db.refresh(existing)
        override = existing
    else:
        override = DlpPolicyOverride(
            provider_type=provider_type,
            category=category,
            action=action,
        )
        db.add(override)
        await db.flush()
        await _log_change(
            db,
            entity_type="dlp_policy_override",
            entity_id=override.id,
            action="create",
            admin_user_id=admin_email,
            changes={
                "provider_type": provider_type,
                "category": category,
                "action": action,
            },
            reason=reason,
        )
        await db.commit()
        await db.refresh(override)

    get_config_store().invalidate("dlp_policy_overrides")
    logger.info(
        "dlp_policy_override_upserted",
        extra={"event": "dlp_policy_override_upserted", "provider_type": provider_type, "category": category, "action": action},
    )
    return override


# ---------------------------------------------------------------------------
# Seed from hardcoded patterns
# ---------------------------------------------------------------------------

async def seed_dlp_rules(db: AsyncSession, admin_email: str = "system") -> int:
    """Insert hardcoded DLP patterns as system rules. Idempotent (ON CONFLICT DO NOTHING)."""
    from app.dlp.patterns import PATTERNS

    count = 0
    for p in PATTERNS:
        stmt = pg_insert(DlpRule).values(
            name=p.name,
            category=p.category,
            severity=p.severity,
            pattern=p.pattern.pattern,  # extract raw string from compiled regex
            description=None,
            enabled=True,
            is_system=True,
        ).on_conflict_do_nothing(
            index_elements=["name"],
            index_where=DlpRule.tenant_id.is_(None),
        )
        result: CursorResult = await db.execute(stmt)  # type: ignore[assignment]
        if result.rowcount > 0:
            count += 1

    if count > 0:
        await db.commit()
        get_config_store().invalidate("dlp_rules")
        logger.info("dlp_rules_seeded", extra={"event": "dlp_rules_seeded", "count": count})

    return count
