"""Approval workflow for critical config changes (four-eyes principle)."""

import logging
import uuid
from datetime import datetime, timezone

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.admin_config.models import ConfigApprovalRequest, ConfigChangeLog

logger = logging.getLogger(__name__)


def _classify_change(entity_type: str, old_values: dict, new_values: dict) -> str | None:
    """Classify a change into a change_type for approval policy lookup."""
    if entity_type == "dlp_policy_override":
        old_action = old_values.get("action", "")
        new_action = new_values.get("action", "")
        if old_action == "BLOCK" and new_action in ("ALLOW", "WARN"):
            return "weaken"
        return "update"

    if entity_type == "dlp_rule":
        if old_values.get("enabled") and not new_values.get("enabled"):
            if old_values.get("is_system"):
                return "disable"
            return "disable_custom"
        return "update"

    if entity_type == "security_config":
        config_key = new_values.get("config_key")
        if config_key == "output_validator_mode":
            if old_values.get("current_mode") == "block" and new_values.get("new_value") in ("log", "off"):
                return "weaken_output_validator"
        elif config_key == "block_threshold":
            if old_values.get("current_value") == "high" and new_values.get("new_value") == "critical":
                return "weaken_block_threshold"
        return "update"

    if entity_type == "rate_limit":
        if new_values.get("rpm") == 0 or new_values.get("tpd") == 0:
            return "disable_limit"
        return "update"

    if entity_type == "rate_limit_tier":
        return "update"

    if entity_type == "rate_limit_client_override":
        return "update"

    return None


async def requires_approval_async(
    entity_type: str, old_values: dict, new_values: dict,
) -> bool:
    """DB-backed approval check via approval_policies table (cached)."""
    from app.admin_config.config_store import get_config_store

    change_type = _classify_change(entity_type, old_values, new_values)
    if not change_type:
        return False

    store = get_config_store()

    async def _load_policies():
        try:
            from sqlalchemy import select

            from app.admin_config.models import ApprovalPolicy
            from app.database import get_session_factory

            async with get_session_factory()() as db:
                result = await db.execute(
                    select(ApprovalPolicy).where(ApprovalPolicy.enabled.is_(True))
                )
                rows = result.scalars().all()
                return {(r.entity_type, r.change_type) for r in rows}
        except Exception as e:
            logger.warning("Failed to load approval policies — using defaults: %s", e)
            return None

    policies = await store.get("approval_policies", _load_policies)

    # Fallback to hardcoded defaults if DB unavailable
    if policies is None:
        policies = {
            ("dlp_policy_override", "weaken"),
            ("dlp_rule", "disable"),
            ("security_config", "weaken_output_validator"),
            ("security_config", "weaken_block_threshold"),
            ("rate_limit", "disable_limit"),
        }

    # Check exact match first, then wildcard "any"
    if (entity_type, change_type) in policies:
        return True
    if (entity_type, "any") in policies:
        return True

    return False


def requires_approval(entity_type: str, old_values: dict, new_values: dict) -> bool:
    """Sync fallback — uses hardcoded defaults (for tests and non-async contexts)."""
    change_type = _classify_change(entity_type, old_values, new_values)
    if not change_type:
        return False
    defaults = {
        ("dlp_policy_override", "weaken"),
        ("dlp_rule", "disable"),
        ("security_config", "weaken_output_validator"),
        ("security_config", "weaken_block_threshold"),
        ("rate_limit", "disable_limit"),
    }
    return (entity_type, change_type) in defaults or (entity_type, "any") in defaults


async def create_approval_request(
    db: AsyncSession,
    *,
    entity_type: str,
    entity_id: uuid.UUID | None,
    action: str,
    proposed_changes: dict,
    requested_by: str,
    reason: str | None = None,
) -> ConfigApprovalRequest:
    request = ConfigApprovalRequest(
        entity_type=entity_type,
        entity_id=entity_id,
        action=action,
        proposed_changes=proposed_changes,
        reason=reason,
        status="pending",
        requested_by=requested_by,
    )
    db.add(request)
    await db.commit()
    await db.refresh(request)

    logger.info(
        "approval_request_created",
        extra={
            "event": "approval_request_created",
            "request_id": str(request.id),
            "entity_type": entity_type,
            "requested_by": requested_by,
        },
    )

    # Webhook notification (if configured)
    await _notify_webhook(request)

    return request


async def list_approval_requests(
    db: AsyncSession, *, status_filter: str | None = None,
) -> list[ConfigApprovalRequest]:
    stmt = select(ConfigApprovalRequest).order_by(
        ConfigApprovalRequest.created_at.desc()
    )
    if status_filter:
        stmt = stmt.where(ConfigApprovalRequest.status == status_filter)
    result = await db.execute(stmt)
    return list(result.scalars().all())


async def get_approval_request(
    db: AsyncSession, request_id: uuid.UUID,
) -> ConfigApprovalRequest | None:
    result = await db.execute(
        select(ConfigApprovalRequest).where(ConfigApprovalRequest.id == request_id)
    )
    return result.scalar_one_or_none()


async def review_request(
    db: AsyncSession,
    request_id: uuid.UUID,
    *,
    approved: bool,
    reviewer_email: str,
    comment: str | None = None,
) -> ConfigApprovalRequest | None:
    """Approve or reject a pending request. Returns None if already reviewed (race condition)."""
    now = datetime.now(timezone.utc)
    new_status = "approved" if approved else "rejected"

    # Atomic update — only transitions from 'pending'
    stmt = (
        update(ConfigApprovalRequest)
        .where(
            ConfigApprovalRequest.id == request_id,
            ConfigApprovalRequest.status == "pending",
        )
        .values(
            status=new_status,
            reviewed_by=reviewer_email,
            review_comment=comment,
            reviewed_at=now,
        )
        .returning(ConfigApprovalRequest.id)
    )
    result = await db.execute(stmt)
    row = result.fetchone()

    if row is None:
        return None  # Already reviewed — race condition

    # Fetch the full object
    req = await get_approval_request(db, request_id)
    assert req is not None

    # Log to audit trail
    db.add(ConfigChangeLog(
        entity_type=req.entity_type,
        entity_id=req.entity_id or req.id,
        action=new_status,
        admin_user_id=reviewer_email,
        changes={
            "approval_request_id": str(req.id),
            "proposed_changes": req.proposed_changes,
            "reviewer_comment": comment,
        },
    ))

    # If approved, apply the change
    if approved:
        await _apply_approved_change(db, req)

    await db.commit()

    logger.info(
        f"approval_request_{new_status}",
        extra={
            "event": f"approval_request_{new_status}",
            "request_id": str(request_id),
            "reviewer": reviewer_email,
        },
    )

    return req


async def _apply_approved_change(
    db: AsyncSession, req: ConfigApprovalRequest,
) -> None:
    """Apply the proposed change after approval."""
    from app.admin_config.config_store import get_config_store

    if req.entity_type == "dlp_policy_override":
        from app.admin_config.dlp_service import upsert_dlp_policy_override
        changes = req.proposed_changes
        await upsert_dlp_policy_override(
            db,
            provider_type=changes["provider_type"],
            category=changes["category"],
            action=changes["action"],
            admin_email=f"approved:{req.requested_by}→{req.reviewed_by}",
        )

    elif req.entity_type == "dlp_rule" and req.entity_id:
        from app.admin_config.dlp_service import update_dlp_rule
        await update_dlp_rule(
            db,
            req.entity_id,
            enabled=req.proposed_changes.get("enabled"),
            admin_email=f"approved:{req.requested_by}→{req.reviewed_by}",
        )

    elif req.entity_type == "security_config":
        from app.api.v1.admin_security_config import _upsert_config
        changes = req.proposed_changes
        config_key = changes.get("config_key")
        new_value = changes.get("new_value")
        if config_key and new_value is not None:
            await _upsert_config(
                db,
                f"security.{config_key}",
                new_value,
                f"approved:{req.requested_by}→{req.reviewed_by}",
            )
            store = get_config_store()
            store.invalidate("security_config")
            logger.info(
                "security_config_approved_applied",
                extra={"event": "security_config_approved_applied", "key": config_key, "value": new_value},
            )

    elif req.entity_type == "rate_limit":
        from app.admin_config.rate_limit_service import upsert_tier_config
        changes = req.proposed_changes
        tier = changes.get("tier")
        rpm = changes.get("rpm")
        tpd = changes.get("tpd")
        if tier is not None and rpm is not None and tpd is not None:
            await upsert_tier_config(
                db,
                tier=tier,
                rpm=rpm,
                tpd=tpd,
                admin_email=f"approved:{req.requested_by}→{req.reviewed_by}",
            )
            logger.info(
                "rate_limit_approved_applied",
                extra={"event": "rate_limit_approved_applied", "tier": tier},
            )


async def count_pending(db: AsyncSession) -> int:
    from sqlalchemy import func
    result = await db.execute(
        select(func.count()).select_from(ConfigApprovalRequest).where(
            ConfigApprovalRequest.status == "pending"
        )
    )
    return result.scalar() or 0


async def _notify_webhook(req: ConfigApprovalRequest) -> None:
    """Send notification via generalized alerting service."""
    from app.alerting.service import fire_alert
    await fire_alert("approval_created", {
        "entity_type": req.entity_type,
        "action": req.action,
        "requested_by": req.requested_by,
        "reason": req.reason,
    })
