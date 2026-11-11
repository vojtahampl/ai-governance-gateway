"""Security configuration admin endpoints — output DLP mode + injection block threshold."""

import logging
import uuid

from fastapi import APIRouter, Depends
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.admin_config.config_store import get_config_store
from app.admin_config.models import ConfigChangeLog, SystemConfig
from app.auth.sso import SSOUser, require_role
from app.database import get_db

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/v1/admin/security", tags=["admin-security"])

VALID_OUTPUT_MODES = {"block", "log", "off"}
VALID_THRESHOLDS = {"critical", "high", "medium", "low"}
VALID_TRANSPARENCY_MODES = {"headers", "body", "both"}


class UpdateSecurityConfigRequest(BaseModel):
    output_validator_mode: str | None = Field(default=None, pattern=r"^(block|log|off)$")
    block_threshold: str | None = Field(default=None, pattern=r"^(critical|high|medium|low)$")
    transparency_enabled: bool | None = None
    transparency_mode: str | None = Field(default=None, pattern=r"^(headers|body|both)$")
    reason: str | None = Field(default=None, max_length=500)


async def _get_system_config(db: AsyncSession, key: str, default=None):
    result = await db.execute(select(SystemConfig).where(SystemConfig.key == key))
    row = result.scalar_one_or_none()
    return row.value if row else default


async def get_security_config(db: AsyncSession) -> dict:
    """Get effective security config (DB first, env fallback)."""
    from app.config.settings import get_settings
    settings = get_settings()

    output_mode = await _get_system_config(db, "security.output_validator_mode")
    threshold = await _get_system_config(db, "security.block_threshold")
    transparency_enabled = await _get_system_config(db, "transparency.enabled")
    transparency_mode = await _get_system_config(db, "transparency.mode")

    return {
        "output_validator_mode": {
            "value": output_mode or settings.output_validator_mode,
            "source": "db" if output_mode else "env",
        },
        "block_threshold": {
            "value": threshold or "high",
            "source": "db" if threshold else "env",
        },
        "transparency_enabled": {
            "value": transparency_enabled if transparency_enabled is not None else False,
            "source": "db" if transparency_enabled is not None else "default",
        },
        "transparency_mode": {
            "value": transparency_mode or "headers",
            "source": "db" if transparency_mode else "default",
        },
    }


@router.get("/config")
async def get_config(
    operator: SSOUser = Depends(require_role("gateway_admin", "dlp_admin", "config_viewer")),
    db: AsyncSession = Depends(get_db),
):
    config = await get_security_config(db)
    return {"config": config}


@router.put("/config")
async def update_config(
    body: UpdateSecurityConfigRequest,
    operator: SSOUser = Depends(require_role("gateway_admin", "dlp_admin")),
    db: AsyncSession = Depends(get_db),
):
    from app.admin_config.approval_service import create_approval_request, requires_approval_async

    store = get_config_store()
    changes = {}

    # ── output_validator_mode: block → log/off requires approval ──
    if body.output_validator_mode is not None:
        current_mode = await _get_system_config(db, "security.output_validator_mode", "block")
        if await requires_approval_async(
            "security_config",
            {"config_key": "output_validator_mode", "current_mode": current_mode},
            {"config_key": "output_validator_mode", "new_value": body.output_validator_mode},
        ):
            req = await create_approval_request(
                db,
                entity_type="security_config",
                entity_id=uuid.UUID("00000000-0000-0000-0000-000000000001"),
                action="weaken_output_validator",
                proposed_changes={
                    "config_key": "output_validator_mode",
                    "current_value": current_mode,
                    "new_value": body.output_validator_mode,
                },
                requested_by=operator.email,
                reason=body.reason,
            )
            return JSONResponse(
                status_code=202,
                content={
                    "approval_required": True,
                    "approval_request_id": str(req.id),
                    "message": "Weakening output_validator_mode requires approval from another administrator.",
                },
            )
        await _upsert_config(db, "security.output_validator_mode", body.output_validator_mode, operator.email)
        changes["output_validator_mode"] = {"old": current_mode, "new": body.output_validator_mode}
        store.invalidate("security_config")

    # ── block_threshold: high → critical requires approval ──
    if body.block_threshold is not None:
        current_threshold = await _get_system_config(db, "security.block_threshold", "high")
        if await requires_approval_async(
            "security_config",
            {"config_key": "block_threshold", "current_value": current_threshold},
            {"config_key": "block_threshold", "new_value": body.block_threshold},
        ):
            req = await create_approval_request(
                db,
                entity_type="security_config",
                entity_id=uuid.UUID("00000000-0000-0000-0000-000000000001"),
                action="weaken_block_threshold",
                proposed_changes={
                    "config_key": "block_threshold",
                    "current_value": current_threshold,
                    "new_value": body.block_threshold,
                },
                requested_by=operator.email,
                reason=body.reason,
            )
            return JSONResponse(
                status_code=202,
                content={
                    "approval_required": True,
                    "approval_request_id": str(req.id),
                    "message": "Weakening block_threshold requires approval from another administrator.",
                },
            )
        await _upsert_config(db, "security.block_threshold", body.block_threshold, operator.email)
        changes["block_threshold"] = {"old": current_threshold, "new": body.block_threshold}
        store.invalidate("security_config")

    if body.transparency_enabled is not None:
        old = await _get_system_config(db, "transparency.enabled", False)
        await _upsert_config(db, "transparency.enabled", body.transparency_enabled, operator.email)
        changes["transparency_enabled"] = {"old": old, "new": body.transparency_enabled}
        store.invalidate("transparency_config")

    if body.transparency_mode is not None:
        old = await _get_system_config(db, "transparency.mode", "headers")
        await _upsert_config(db, "transparency.mode", body.transparency_mode, operator.email)
        changes["transparency_mode"] = {"old": old, "new": body.transparency_mode}
        store.invalidate("transparency_config")

    if changes:
        db.add(ConfigChangeLog(
            entity_type="security_config",
            entity_id=uuid.UUID("00000000-0000-0000-0000-000000000001"),  # sentinel for security_config
            action="update",
            admin_user_id=operator.email,
            changes=changes,
            reason=body.reason,
        ))
        await db.commit()
        logger.info("security_config_updated", extra={"event": "security_config_updated", "changes": list(changes.keys())})
        from app.alerting.service import fire_alert
        await fire_alert("config_change", {"entity_type": "security_config", "admin_user": operator.email})

    config = await get_security_config(db)
    return {"config": config}


async def _upsert_config(db: AsyncSession, key: str, value, updated_by: str):
    from sqlalchemy import func as sa_func
    from sqlalchemy.dialects.postgresql import insert as pg_insert
    stmt = pg_insert(SystemConfig).values(
        key=key, value=value, updated_by=updated_by,
    ).on_conflict_do_update(
        index_elements=["key"],
        set_={"value": value, "updated_by": updated_by, "updated_at": sa_func.now()},
    )
    await db.execute(stmt)
