"""Provider registry admin endpoints — data residency tagging for governance."""

import logging

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.admin_config.config_store import get_config_store
from app.admin_config.models import ConfigChangeLog, ProviderRegistryEntry
from app.auth.sso import SSOUser, require_role
from app.database import get_db

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/v1/admin/providers", tags=["admin-providers"])

VALID_DATA_REGIONS = ["EU", "US", "local", "unknown"]
VALID_PROVIDER_TYPES = ["cloud", "local"]


class UpdateProviderRequest(BaseModel):
    display_name: str | None = Field(default=None, max_length=100)
    provider_type: str | None = Field(default=None, max_length=20)
    data_region: str | None = Field(default=None, max_length=20)
    hosting_entity: str | None = Field(default=None, max_length=200)
    data_processing_location: str | None = Field(default=None, max_length=200)
    compliance_certs: list[str] | None = None
    sla_url: str | None = Field(default=None, max_length=500)
    exit_strategy_notes: str | None = None
    reason: str | None = Field(default=None, max_length=500)


def _entry_to_dict(entry: ProviderRegistryEntry) -> dict:
    return {
        "id": str(entry.id),
        "provider_key": entry.provider_key,
        "display_name": entry.display_name,
        "provider_type": entry.provider_type,
        "data_region": entry.data_region,
        "hosting_entity": entry.hosting_entity,
        "data_processing_location": entry.data_processing_location,
        "compliance_certs": entry.compliance_certs,
        "sla_url": entry.sla_url,
        "exit_strategy_notes": entry.exit_strategy_notes,
        "created_at": entry.created_at.isoformat() if entry.created_at else None,
        "updated_at": entry.updated_at.isoformat() if entry.updated_at else None,
    }


@router.get("")
async def list_providers(
    operator: SSOUser = Depends(require_role("gateway_admin", "config_viewer")),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(select(ProviderRegistryEntry).order_by(ProviderRegistryEntry.provider_key))
    entries = result.scalars().all()
    return {"providers": [_entry_to_dict(e) for e in entries]}


@router.get("/export")
async def export_providers(
    operator: SSOUser = Depends(require_role("gateway_admin", "config_viewer")),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(select(ProviderRegistryEntry).order_by(ProviderRegistryEntry.provider_key))
    entries = result.scalars().all()
    data = [_entry_to_dict(e) for e in entries]
    return JSONResponse(
        content={"providers": data},
        headers={"Content-Disposition": "attachment; filename=provider_registry.json"},
    )


@router.get("/{provider_key}")
async def get_provider(
    provider_key: str,
    operator: SSOUser = Depends(require_role("gateway_admin", "config_viewer")),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(
        select(ProviderRegistryEntry).where(ProviderRegistryEntry.provider_key == provider_key)
    )
    entry = result.scalar_one_or_none()
    if entry is None:
        raise HTTPException(status_code=404, detail=f"Provider '{provider_key}' not found")
    return _entry_to_dict(entry)


@router.put("/{provider_key}")
async def update_provider(
    provider_key: str,
    body: UpdateProviderRequest,
    operator: SSOUser = Depends(require_role("gateway_admin")),
    db: AsyncSession = Depends(get_db),
):
    if body.data_region is not None and body.data_region not in VALID_DATA_REGIONS:
        raise HTTPException(
            status_code=422,
            detail=f"Invalid data_region '{body.data_region}'. Must be one of: {VALID_DATA_REGIONS}",
        )
    if body.provider_type is not None and body.provider_type not in VALID_PROVIDER_TYPES:
        raise HTTPException(
            status_code=422,
            detail=f"Invalid provider_type '{body.provider_type}'. Must be one of: {VALID_PROVIDER_TYPES}",
        )

    result = await db.execute(
        select(ProviderRegistryEntry).where(ProviderRegistryEntry.provider_key == provider_key)
    )
    entry = result.scalar_one_or_none()
    if entry is None:
        raise HTTPException(status_code=404, detail=f"Provider '{provider_key}' not found")

    changes: dict = {}
    if body.display_name is not None:
        changes["display_name"] = {"old": entry.display_name, "new": body.display_name}
        entry.display_name = body.display_name
    if body.provider_type is not None:
        changes["provider_type"] = {"old": entry.provider_type, "new": body.provider_type}
        entry.provider_type = body.provider_type
    if body.data_region is not None:
        changes["data_region"] = {"old": entry.data_region, "new": body.data_region}
        entry.data_region = body.data_region
    if body.hosting_entity is not None:
        changes["hosting_entity"] = {"old": entry.hosting_entity, "new": body.hosting_entity}
        entry.hosting_entity = body.hosting_entity
    if body.data_processing_location is not None:
        changes["data_processing_location"] = {"old": entry.data_processing_location, "new": body.data_processing_location}
        entry.data_processing_location = body.data_processing_location
    if body.compliance_certs is not None:
        changes["compliance_certs"] = {"old": entry.compliance_certs, "new": body.compliance_certs}
        entry.compliance_certs = body.compliance_certs
    if body.sla_url is not None:
        changes["sla_url"] = {"old": entry.sla_url, "new": body.sla_url}
        entry.sla_url = body.sla_url
    if body.exit_strategy_notes is not None:
        changes["exit_strategy_notes"] = {"old": entry.exit_strategy_notes, "new": body.exit_strategy_notes}
        entry.exit_strategy_notes = body.exit_strategy_notes

    if changes:
        db.add(ConfigChangeLog(
            entity_type="provider_registry",
            entity_id=entry.id,
            action="update",
            admin_user_id=operator.email,
            changes=changes,
            reason=body.reason,
        ))
        await db.commit()
        await db.refresh(entry)
        store = get_config_store()
        store.invalidate("provider_registry")
        from app.alerting.service import fire_alert
        await fire_alert("config_change", {"entity_type": "provider_registry", "admin_user": operator.email})

    return _entry_to_dict(entry)
