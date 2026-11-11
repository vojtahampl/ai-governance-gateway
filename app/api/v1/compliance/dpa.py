"""DPA Register — CRUD endpoints for Data Processing Agreements."""

import logging
import uuid
from datetime import date

from fastapi import APIRouter, Depends, HTTPException, Path
from pydantic import BaseModel, Field
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.admin_config.models import ProviderRegistryEntry
from app.auth.sso import SSOUser, require_role
from app.compliance.dpa_models import DpaRecord
from app.database import get_db

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/v1/admin/compliance", tags=["admin-compliance"])


class DpaRecordCreate(BaseModel):
    provider_key: str = Field(..., max_length=50)
    dpa_signed_date: date | None = None
    dpa_document_url: str | None = Field(None, max_length=500, pattern=r"^https?://")
    scc_required: bool = False
    scc_status: str | None = Field(None, max_length=50)
    review_due_date: date | None = None


class DpaRecordUpdate(BaseModel):
    dpa_signed_date: date | None = None
    dpa_document_url: str | None = Field(None, max_length=500, pattern=r"^https?://")
    scc_required: bool | None = None
    scc_status: str | None = Field(None, max_length=50)
    review_due_date: date | None = None


@router.get("/dpa-register")
async def list_dpa_records(
    operator: SSOUser = Depends(require_role("gateway_admin")),
    db: AsyncSession = Depends(get_db),
):
    """List all DPA records joined with provider display name."""
    stmt = (
        select(DpaRecord, ProviderRegistryEntry.display_name)
        .outerjoin(
            ProviderRegistryEntry,
            DpaRecord.provider_key == ProviderRegistryEntry.provider_key,
        )
        .order_by(DpaRecord.created_at.desc())
    )
    rows = (await db.execute(stmt)).all()
    items = []
    for dpa, display_name in rows:
        items.append({
            "id": str(dpa.id),
            "provider_key": dpa.provider_key,
            "provider_display_name": display_name,
            "dpa_signed_date": dpa.dpa_signed_date.isoformat() if dpa.dpa_signed_date else None,
            "dpa_document_url": dpa.dpa_document_url,
            "scc_required": dpa.scc_required,
            "scc_status": dpa.scc_status,
            "review_due_date": dpa.review_due_date.isoformat() if dpa.review_due_date else None,
            "created_at": dpa.created_at.isoformat() if dpa.created_at else None,
            "updated_at": dpa.updated_at.isoformat() if dpa.updated_at else None,
        })
    return {"items": items}


@router.post("/dpa-register", status_code=201)
async def create_dpa_record(
    body: DpaRecordCreate,
    operator: SSOUser = Depends(require_role("gateway_admin")),
    db: AsyncSession = Depends(get_db),
):
    """Create a new DPA record."""
    record = DpaRecord(
        provider_key=body.provider_key,
        dpa_signed_date=body.dpa_signed_date,
        dpa_document_url=body.dpa_document_url,
        scc_required=body.scc_required,
        scc_status=body.scc_status,
        review_due_date=body.review_due_date,
    )
    db.add(record)
    await db.commit()
    await db.refresh(record)
    logger.info(
        "DPA record created",
        extra={"dpa_id": str(record.id), "provider_key": record.provider_key, "admin": operator.email},
    )
    return {"id": str(record.id), "provider_key": record.provider_key}


@router.put("/dpa-register/{record_id}")
async def update_dpa_record(
    body: DpaRecordUpdate,
    record_id: uuid.UUID = Path(...),
    operator: SSOUser = Depends(require_role("gateway_admin")),
    db: AsyncSession = Depends(get_db),
):
    """Update an existing DPA record."""
    record = await db.get(DpaRecord, record_id)
    if not record:
        raise HTTPException(status_code=404, detail="DPA record not found")

    update_data = body.model_dump(exclude_unset=True)
    for field, value in update_data.items():
        setattr(record, field, value)
    await db.commit()
    await db.refresh(record)
    logger.info(
        "DPA record updated",
        extra={"dpa_id": str(record.id), "fields": list(update_data.keys()), "admin": operator.email},
    )
    return {"id": str(record.id), "updated_fields": list(update_data.keys())}


@router.delete("/dpa-register/{record_id}")
async def delete_dpa_record(
    record_id: uuid.UUID = Path(...),
    operator: SSOUser = Depends(require_role("gateway_admin")),
    db: AsyncSession = Depends(get_db),
):
    """Delete a DPA record."""
    record = await db.get(DpaRecord, record_id)
    if not record:
        raise HTTPException(status_code=404, detail="DPA record not found")

    await db.execute(delete(DpaRecord).where(DpaRecord.id == record_id))
    await db.commit()
    logger.info(
        "DPA record deleted",
        extra={"dpa_id": str(record_id), "provider_key": record.provider_key, "admin": operator.email},
    )
    return {"deleted": True, "id": str(record_id)}
