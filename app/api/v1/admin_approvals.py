"""Config change approval endpoints — four-eyes workflow."""

import logging
import uuid

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from app.admin_config.approval_service import (
    count_pending,
    get_approval_request,
    list_approval_requests,
    review_request,
)
from app.auth.sso import SSOUser, require_role
from app.database import get_db

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/v1/admin/approvals", tags=["admin-approvals"])


class ReviewRequest(BaseModel):
    comment: str | None = Field(default=None, max_length=500)


def _request_to_dict(req) -> dict:
    return {
        "id": str(req.id),
        "entity_type": req.entity_type,
        "entity_id": str(req.entity_id) if req.entity_id else None,
        "action": req.action,
        "proposed_changes": req.proposed_changes,
        "reason": req.reason,
        "status": req.status,
        "requested_by": req.requested_by,
        "reviewed_by": req.reviewed_by,
        "review_comment": req.review_comment,
        "created_at": req.created_at.isoformat(),
        "reviewed_at": req.reviewed_at.isoformat() if req.reviewed_at else None,
    }


@router.get("")
async def list_requests(
    status: str | None = None,
    operator: SSOUser = Depends(require_role("gateway_admin", "dlp_admin", "rate_limit_admin", "config_viewer")),
    db: AsyncSession = Depends(get_db),
):
    requests = await list_approval_requests(db, status_filter=status)
    return {"requests": [_request_to_dict(r) for r in requests], "total": len(requests)}


@router.get("/pending-count")
async def get_pending_count(
    operator: SSOUser = Depends(require_role("gateway_admin", "dlp_admin", "rate_limit_admin", "config_viewer")),
    db: AsyncSession = Depends(get_db),
):
    count = await count_pending(db)
    return {"pending_count": count}


@router.get("/{request_id}")
async def get_request(
    request_id: uuid.UUID,
    operator: SSOUser = Depends(require_role("gateway_admin", "dlp_admin", "rate_limit_admin", "config_viewer")),
    db: AsyncSession = Depends(get_db),
):
    req = await get_approval_request(db, request_id)
    if not req:
        raise HTTPException(
            status_code=404,
            detail={"error": {"code": "request_not_found", "message": "Approval request not found"}},
        )
    return {"request": _request_to_dict(req)}


@router.post("/{request_id}/approve")
async def approve_request(
    request_id: uuid.UUID,
    body: ReviewRequest,
    operator: SSOUser = Depends(require_role("gateway_admin", "config_approver")),
    db: AsyncSession = Depends(get_db),
):
    # Check self-approval
    req = await get_approval_request(db, request_id)
    if not req:
        raise HTTPException(
            status_code=404,
            detail={"error": {"code": "request_not_found", "message": "Approval request not found"}},
        )
    if req.requested_by == operator.email:
        raise HTTPException(
            status_code=403,
            detail={"error": {"code": "self_approval_blocked", "message": "Cannot approve your own request"}},
        )

    result = await review_request(
        db, request_id, approved=True, reviewer_email=operator.email, comment=body.comment,
    )
    if result is None:
        raise HTTPException(
            status_code=409,
            detail={"error": {"code": "already_reviewed", "message": "This request has already been reviewed"}},
        )
    return {"request": _request_to_dict(result)}


@router.post("/{request_id}/reject")
async def reject_request(
    request_id: uuid.UUID,
    body: ReviewRequest,
    operator: SSOUser = Depends(require_role("gateway_admin", "config_approver")),
    db: AsyncSession = Depends(get_db),
):
    result = await review_request(
        db, request_id, approved=False, reviewer_email=operator.email, comment=body.comment,
    )
    if result is None:
        raise HTTPException(
            status_code=409,
            detail={"error": {"code": "already_reviewed", "message": "This request has already been reviewed"}},
        )
    return {"request": _request_to_dict(result)}


# ---------------------------------------------------------------------------
# Approval Policies CRUD
# ---------------------------------------------------------------------------

class UpsertApprovalPolicyRequest(BaseModel):
    entity_type: str = Field(..., pattern=r"^(dlp_rule|dlp_policy_override|rate_limit_tier|rate_limit_client_override)$")
    change_type: str = Field(..., pattern=r"^(weaken|disable|create|delete|update|any)$")
    enabled: bool = Field(default=True)


def _policy_to_dict(policy) -> dict:
    return {
        "id": str(policy.id),
        "entity_type": policy.entity_type,
        "change_type": policy.change_type,
        "enabled": policy.enabled,
        "created_at": policy.created_at.isoformat(),
    }


@router.get("/policies")
async def list_approval_policies(
    operator: SSOUser = Depends(require_role("gateway_admin", "config_approver", "config_viewer")),
    db: AsyncSession = Depends(get_db),
):
    from sqlalchemy import select

    from app.admin_config.models import ApprovalPolicy
    result = await db.execute(select(ApprovalPolicy).order_by(ApprovalPolicy.entity_type))
    policies = list(result.scalars().all())
    return {"policies": [_policy_to_dict(p) for p in policies], "total": len(policies)}


@router.put("/policies")
async def upsert_approval_policy(
    body: UpsertApprovalPolicyRequest,
    operator: SSOUser = Depends(require_role("gateway_admin")),
    db: AsyncSession = Depends(get_db),
):
    from sqlalchemy import select

    from app.admin_config.config_store import get_config_store
    from app.admin_config.models import ApprovalPolicy

    result = await db.execute(
        select(ApprovalPolicy).where(
            ApprovalPolicy.entity_type == body.entity_type,
            ApprovalPolicy.change_type == body.change_type,
            ApprovalPolicy.tenant_id.is_(None),
        )
    )
    existing = result.scalar_one_or_none()

    if existing:
        existing.enabled = body.enabled
        await db.commit()
        await db.refresh(existing)
        policy = existing
    else:
        policy = ApprovalPolicy(
            entity_type=body.entity_type,
            change_type=body.change_type,
            enabled=body.enabled,
        )
        db.add(policy)
        await db.commit()
        await db.refresh(policy)

    get_config_store().invalidate("approval_policies")
    return {"policy": _policy_to_dict(policy)}
