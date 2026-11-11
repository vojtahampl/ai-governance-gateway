"""Processing Purposes — CRUD (GDPR Art. 30 — per-activity lawful basis)."""

import logging
import uuid

from fastapi import APIRouter, Depends, HTTPException, Path
from pydantic import BaseModel, Field
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.sso import SSOUser, require_role
from app.compliance.purpose_models import ProcessingPurpose
from app.database import get_db

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/v1/admin/compliance", tags=["admin-compliance"])


class ProcessingPurposeCreate(BaseModel):
    purpose: str = Field(..., max_length=200)
    description: str | None = None
    lawful_basis: str = Field(
        ...,
        pattern="^(legitimate_interest|contract|consent|legal_obligation|vital_interest|public_interest)$",
    )
    data_categories: list[str] | None = None
    retention_days: int | None = Field(None, ge=1)


class ProcessingPurposeUpdate(BaseModel):
    purpose: str | None = Field(None, max_length=200)
    description: str | None = None
    lawful_basis: str | None = Field(
        None,
        pattern="^(legitimate_interest|contract|consent|legal_obligation|vital_interest|public_interest)$",
    )
    data_categories: list[str] | None = None
    retention_days: int | None = Field(None, ge=1)


@router.get("/processing-purposes")
async def list_processing_purposes(
    operator: SSOUser = Depends(require_role("gateway_admin")),
    db: AsyncSession = Depends(get_db),
):
    """List all processing purposes with their lawful basis."""
    rows = (await db.execute(
        select(ProcessingPurpose).order_by(ProcessingPurpose.created_at)
    )).scalars().all()

    return {"items": [
        {
            "id": str(p.id),
            "purpose": p.purpose,
            "description": p.description,
            "lawful_basis": p.lawful_basis,
            "data_categories": p.data_categories,
            "retention_days": p.retention_days,
            "created_at": p.created_at.isoformat() if p.created_at else None,
            "updated_at": p.updated_at.isoformat() if p.updated_at else None,
        }
        for p in rows
    ]}


@router.post("/processing-purposes", status_code=201)
async def create_processing_purpose(
    body: ProcessingPurposeCreate,
    operator: SSOUser = Depends(require_role("gateway_admin")),
    db: AsyncSession = Depends(get_db),
):
    """Create a new processing purpose with lawful basis."""
    record = ProcessingPurpose(
        purpose=body.purpose,
        description=body.description,
        lawful_basis=body.lawful_basis,
        data_categories=body.data_categories,
        retention_days=body.retention_days,
    )
    db.add(record)
    await db.commit()
    await db.refresh(record)
    logger.info(
        "Processing purpose created",
        extra={"purpose_id": str(record.id), "purpose": record.purpose, "admin": operator.email},
    )
    return {"id": str(record.id), "purpose": record.purpose, "lawful_basis": record.lawful_basis}


@router.put("/processing-purposes/{purpose_id}")
async def update_processing_purpose(
    body: ProcessingPurposeUpdate,
    purpose_id: uuid.UUID = Path(...),
    operator: SSOUser = Depends(require_role("gateway_admin")),
    db: AsyncSession = Depends(get_db),
):
    """Update an existing processing purpose."""
    record = await db.get(ProcessingPurpose, purpose_id)
    if not record:
        raise HTTPException(status_code=404, detail="Processing purpose not found")

    update_data = body.model_dump(exclude_unset=True)
    for field, value in update_data.items():
        setattr(record, field, value)
    await db.commit()
    await db.refresh(record)
    logger.info(
        "Processing purpose updated",
        extra={"purpose_id": str(record.id), "fields": list(update_data.keys()), "admin": operator.email},
    )
    return {"id": str(record.id), "updated_fields": list(update_data.keys())}


@router.delete("/processing-purposes/{purpose_id}")
async def delete_processing_purpose(
    purpose_id: uuid.UUID = Path(...),
    operator: SSOUser = Depends(require_role("gateway_admin")),
    db: AsyncSession = Depends(get_db),
):
    """Delete a processing purpose."""
    record = await db.get(ProcessingPurpose, purpose_id)
    if not record:
        raise HTTPException(status_code=404, detail="Processing purpose not found")

    await db.execute(delete(ProcessingPurpose).where(ProcessingPurpose.id == purpose_id))
    await db.commit()
    logger.info(
        "Processing purpose deleted",
        extra={"purpose_id": str(purpose_id), "purpose": record.purpose, "admin": operator.email},
    )
    return {"deleted": True, "id": str(purpose_id)}
