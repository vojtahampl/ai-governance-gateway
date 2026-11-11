"""Rate limit configuration admin endpoints — tier CRUD + client overrides with env fallback."""

import logging
import uuid

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from app.admin_config.rate_limit_service import (
    VALID_TIERS,
    delete_client_override,
    get_effective_tier_config,
    list_client_overrides,
    upsert_client_override,
    upsert_tier_config,
)
from app.auth.sso import SSOUser, require_role
from app.database import get_db

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/v1/admin/rate-limits", tags=["admin-rate-limits"])


class UpsertTierConfigRequest(BaseModel):
    tier: str = Field(..., pattern=r"^(restricted|standard|premium)$")
    rpm: int = Field(..., ge=0, le=10000)
    tpd: int = Field(..., ge=0, le=100_000_000)
    reason: str | None = Field(default=None, max_length=500)


def _tier_config_to_dict(config) -> dict:
    return {
        "id": str(config.id),
        "tier": config.tier,
        "rpm": config.rpm,
        "tpd": config.tpd,
        "source": "db",
        "created_at": config.created_at.isoformat(),
        "updated_at": config.updated_at.isoformat(),
    }


@router.get("/tiers")
async def list_tiers(
    operator: SSOUser = Depends(require_role("gateway_admin", "rate_limit_admin", "config_viewer")),
    db: AsyncSession = Depends(get_db),
):
    """Return all 3 tiers with effective values (DB or env fallback)."""
    tiers = []
    for tier_name in sorted(VALID_TIERS):
        effective = await get_effective_tier_config(db, tier_name)
        tiers.append(effective)
    return {"tiers": tiers}


@router.put("/tiers")
async def upsert_tier(
    body: UpsertTierConfigRequest,
    operator: SSOUser = Depends(require_role("gateway_admin", "rate_limit_admin")),
    db: AsyncSession = Depends(get_db),
):
    from app.admin_config.approval_service import create_approval_request, requires_approval_async

    # RPM=0 or TPD=0 disables the limit entirely — requires approval
    if await requires_approval_async(
        "rate_limit",
        {},
        {"rpm": body.rpm, "tpd": body.tpd},
    ):
        req = await create_approval_request(
            db,
            entity_type="rate_limit",
            entity_id=None,
            action="disable_limit",
            proposed_changes={
                "tier": body.tier,
                "rpm": body.rpm,
                "tpd": body.tpd,
            },
            requested_by=operator.email,
            reason=body.reason,
        )
        return JSONResponse(
            status_code=202,
            content={
                "approval_required": True,
                "approval_request_id": str(req.id),
                "message": "Setting RPM or TPD to 0 disables the rate limit and requires approval from another administrator.",
            },
        )

    config = await upsert_tier_config(
        db,
        tier=body.tier,
        rpm=body.rpm,
        tpd=body.tpd,
        admin_email=operator.email,
        reason=body.reason,
    )
    from app.alerting.service import fire_alert
    await fire_alert("config_change", {"entity_type": "rate_limit_tier", "admin_user": operator.email})
    return {"tier": _tier_config_to_dict(config)}


@router.get("/tiers/{tier}")
async def get_tier(
    tier: str,
    operator: SSOUser = Depends(require_role("gateway_admin", "rate_limit_admin", "config_viewer")),
    db: AsyncSession = Depends(get_db),
):
    if tier not in VALID_TIERS:
        raise HTTPException(
            status_code=404,
            detail={"error": {"code": "tier_not_found", "message": f"Unknown tier: {tier}"}},
        )
    effective = await get_effective_tier_config(db, tier)
    return {"tier": effective}


# ---------------------------------------------------------------------------
# Client Overrides
# ---------------------------------------------------------------------------

class UpsertClientOverrideRequest(BaseModel):
    client_id: uuid.UUID
    rpm: int | None = Field(default=None, ge=0, le=10000)
    tpd: int | None = Field(default=None, ge=0, le=100_000_000)
    reason: str | None = Field(default=None, max_length=500)


def _override_to_dict(override) -> dict:
    return {
        "id": str(override.id),
        "client_id": str(override.client_id),
        "rpm": override.rpm,
        "tpd": override.tpd,
        "reason": override.reason,
        "created_at": override.created_at.isoformat(),
        "updated_at": override.updated_at.isoformat(),
    }


@router.get("/client-overrides")
async def list_overrides(
    operator: SSOUser = Depends(require_role("gateway_admin", "rate_limit_admin", "config_viewer")),
    db: AsyncSession = Depends(get_db),
):
    overrides = await list_client_overrides(db)
    return {"overrides": [_override_to_dict(o) for o in overrides], "total": len(overrides)}


@router.put("/client-overrides")
async def upsert_override(
    body: UpsertClientOverrideRequest,
    operator: SSOUser = Depends(require_role("gateway_admin", "rate_limit_admin")),
    db: AsyncSession = Depends(get_db),
):
    override = await upsert_client_override(
        db,
        client_id=body.client_id,
        rpm=body.rpm,
        tpd=body.tpd,
        reason=body.reason,
        admin_email=operator.email,
    )
    from app.alerting.service import fire_alert
    await fire_alert("config_change", {"entity_type": "rate_limit_client_override", "admin_user": operator.email})
    return {"override": _override_to_dict(override)}


@router.delete("/client-overrides/{client_id}")
async def delete_override(
    client_id: uuid.UUID,
    operator: SSOUser = Depends(require_role("gateway_admin", "rate_limit_admin")),
    db: AsyncSession = Depends(get_db),
):
    deleted = await delete_client_override(db, client_id, admin_email=operator.email)
    if not deleted:
        raise HTTPException(
            status_code=404,
            detail={"error": {"code": "override_not_found", "message": "No override for this client"}},
        )
    return {"deleted": True}
