"""Administrace containmentu — uroven mezi odvolanim klienta a zastavenim sluzby.

Zmena rezimu je provozni rozhodnuti s dopadem na vsechny klienty, takze se
zapisuje do auditu zmen konfigurace stejne jako kazda jina zmena nastaveni.
"""
import logging
import uuid

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.admin_config.config_store import get_config_store
from app.admin_config.models import ConfigChangeLog, SystemConfig
from app.auth.sso import SSOUser, require_role
from app.database import get_db
from app.governance import containment

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/v1/admin/containment", tags=["admin-containment"])

#: `config_change_log` vyzaduje entity_id; containment je jedinacek.
_SENTINEL_ENTITY_ID = uuid.UUID("00000000-0000-0000-0000-000000000003")


class ContainmentUpdate(BaseModel):
    mode: str = Field(..., description="normal | restricted | halted")
    allowed_client_ids: list[str] = Field(default_factory=list)
    reason: str | None = Field(default=None, max_length=500)


async def _upsert(db: AsyncSession, key: str, value, actor: str) -> None:
    row = (await db.execute(select(SystemConfig).where(SystemConfig.key == key))).scalar_one_or_none()
    if row:
        row.value = value
    else:
        db.add(SystemConfig(key=key, value=value))
    db.add(ConfigChangeLog(
        entity_type="containment",
        entity_id=_SENTINEL_ENTITY_ID,
        action="update",
        admin_user_id=actor,
        changes={key: value},
    ))


@router.get("")
async def get_containment(
    operator: SSOUser = Depends(require_role("gateway_admin", "config_viewer")),
    db: AsyncSession = Depends(get_db),
):
    state = await containment.current_state(db)
    return {
        "mode": state.mode,
        "allowed_client_ids": sorted(state.allowed_client_ids),
        "reason": state.reason,
        "active": state.is_active,
        "modes": list(containment.VALID_MODES),
    }


@router.put("")
async def set_containment(
    body: ContainmentUpdate,
    operator: SSOUser = Depends(require_role("gateway_admin")),
    db: AsyncSession = Depends(get_db),
):
    mode = body.mode.strip().lower()
    if mode not in containment.VALID_MODES:
        raise HTTPException(
            status_code=422,
            detail={"error": {
                "code": "invalid_containment_mode",
                "message": f"mode must be one of {list(containment.VALID_MODES)}",
            }},
        )
    if mode == containment.MODE_RESTRICTED and not body.allowed_client_ids:
        # Restricted bez seznamu je totez jako halted, jen mene citelne. Lepsi
        # vyzadovat vedome rozhodnuti nez nechat operatora myslet si neco jineho.
        raise HTTPException(
            status_code=422,
            detail={"error": {
                "code": "empty_allow_list",
                "message": "restricted mode requires at least one allowed client id; "
                           "use mode 'halted' to stop all traffic",
            }},
        )

    await _upsert(db, containment.CONFIG_KEY_MODE, mode, operator.email)
    await _upsert(db, containment.CONFIG_KEY_ALLOWED, body.allowed_client_ids, operator.email)
    await _upsert(db, containment.CONFIG_KEY_REASON, body.reason, operator.email)
    await db.commit()
    get_config_store().invalidate("containment")

    logger.critical(
        "CONTAINMENT MODE CHANGED to '%s' by %s (reason: %s)",
        mode, operator.email, body.reason or "not given",
    )
    from app.alerting.service import fire_alert
    await fire_alert("containment_changed", {
        "mode": mode, "by": operator.email, "reason": body.reason,
        "allowed_clients": len(body.allowed_client_ids),
    })

    return {"mode": mode, "allowed_client_ids": body.allowed_client_ids, "reason": body.reason}
