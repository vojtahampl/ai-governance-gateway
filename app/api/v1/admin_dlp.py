"""DLP configuration admin endpoints — rule CRUD, policy matrix, regex test, seed."""

import logging
import uuid

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from app.admin_config.dlp_service import (
    create_dlp_rule,
    get_dlp_policy_matrix,
    get_dlp_rule,
    list_dlp_rules,
    seed_dlp_rules,
    update_dlp_rule,
    upsert_dlp_policy_override,
)
from app.admin_config.regex_validator import RegexValidationError, run_regex_test, validate_regex
from app.auth.sso import SSOUser, require_role
from app.database import get_db

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/v1/admin/dlp", tags=["admin-dlp"])


# ---------------------------------------------------------------------------
# Pydantic schemas
# ---------------------------------------------------------------------------

class CreateDlpRuleRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=100)
    category: str = Field(..., pattern=r"^(SECRETS|PII|SENSITIVE_NATIONAL_ID|FINANCIAL|INTERNAL)$")
    severity: str = Field(..., pattern=r"^(high|medium|low)$")
    pattern: str = Field(..., min_length=1, max_length=2000)
    description: str | None = Field(default=None, max_length=1000)
    enabled: bool = Field(default=True)
    reason: str | None = Field(default=None, max_length=500)


class UpdateDlpRuleRequest(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=100)
    category: str | None = Field(default=None, pattern=r"^(SECRETS|PII|SENSITIVE_NATIONAL_ID|FINANCIAL|INTERNAL)$")
    severity: str | None = Field(default=None, pattern=r"^(high|medium|low)$")
    pattern: str | None = Field(default=None, min_length=1, max_length=2000)
    description: str | None = None
    enabled: bool | None = None
    reason: str | None = Field(default=None, max_length=500)


class UpsertPolicyOverrideRequest(BaseModel):
    provider_type: str = Field(..., pattern=r"^(cloud|local)$")
    category: str = Field(..., pattern=r"^(SECRETS|PII|SENSITIVE_NATIONAL_ID|FINANCIAL|INTERNAL)$")
    action: str = Field(..., pattern=r"^(BLOCK|WARN|ALLOW)$")
    reason: str | None = Field(default=None, max_length=500)


class TestRegexRequest(BaseModel):
    pattern: str = Field(..., min_length=1, max_length=2000)
    sample_text: str = Field(..., min_length=1, max_length=10000)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _rule_to_dict(rule) -> dict:
    return {
        "id": str(rule.id),
        "name": rule.name,
        "category": rule.category,
        "severity": rule.severity,
        "pattern": rule.pattern,
        "description": rule.description,
        "enabled": rule.enabled,
        "is_system": rule.is_system,
        "created_at": rule.created_at.isoformat(),
        "updated_at": rule.updated_at.isoformat(),
    }


def _override_to_dict(override) -> dict:
    return {
        "id": str(override.id),
        "provider_type": override.provider_type,
        "category": override.category,
        "action": override.action,
        "created_at": override.created_at.isoformat(),
        "updated_at": override.updated_at.isoformat(),
    }


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------

@router.get("/rules")
async def list_rules(
    enabled_only: bool = False,
    operator: SSOUser = Depends(require_role("gateway_admin", "dlp_admin", "config_viewer")),
    db: AsyncSession = Depends(get_db),
):
    rules = await list_dlp_rules(db, enabled_only=enabled_only)
    return {"rules": [_rule_to_dict(r) for r in rules], "total": len(rules)}


@router.post("/rules", status_code=201)
async def create_rule(
    body: CreateDlpRuleRequest,
    operator: SSOUser = Depends(require_role("gateway_admin", "dlp_admin")),
    db: AsyncSession = Depends(get_db),
):
    try:
        rule = await create_dlp_rule(
            db,
            name=body.name,
            category=body.category,
            severity=body.severity,
            pattern=body.pattern,
            description=body.description,
            enabled=body.enabled,
            admin_email=operator.email,
            reason=body.reason,
        )
    except RegexValidationError as e:
        raise HTTPException(
            status_code=422,
            detail={"error": {"code": e.code, "message": e.message}},
        )
    return {"rule": _rule_to_dict(rule)}


@router.get("/rules/{rule_id}")
async def get_rule(
    rule_id: uuid.UUID,
    operator: SSOUser = Depends(require_role("gateway_admin", "dlp_admin", "config_viewer")),
    db: AsyncSession = Depends(get_db),
):
    rule = await get_dlp_rule(db, rule_id)
    if rule is None:
        raise HTTPException(
            status_code=404,
            detail={"error": {"code": "dlp_rule_not_found", "message": "DLP rule not found"}},
        )
    return {"rule": _rule_to_dict(rule)}


@router.patch("/rules/{rule_id}")
async def update_rule(
    rule_id: uuid.UUID,
    body: UpdateDlpRuleRequest,
    operator: SSOUser = Depends(require_role("gateway_admin", "dlp_admin")),
    db: AsyncSession = Depends(get_db),
):
    # Check if disabling a system rule requires approval
    if body.enabled is False:
        from app.admin_config.approval_service import (
            create_approval_request,
            requires_approval_async,
        )
        existing_rule = await get_dlp_rule(db, rule_id)
        if existing_rule and await requires_approval_async(
            "dlp_rule",
            {"is_system": existing_rule.is_system, "enabled": existing_rule.enabled},
            {"enabled": False},
        ):
            req = await create_approval_request(
                db,
                entity_type="dlp_rule",
                entity_id=rule_id,
                action="disable",
                proposed_changes={"enabled": False},
                requested_by=operator.email,
                reason=body.reason,
            )
            return JSONResponse(
                status_code=202,
                content={
                    "approval_required": True,
                    "approval_request_id": str(req.id),
                    "message": "Disabling a system rule requires approval from another administrator.",
                },
            )

    try:
        rule = await update_dlp_rule(
            db,
            rule_id,
            name=body.name,
            category=body.category,
            severity=body.severity,
            pattern=body.pattern,
            description=body.description,
            enabled=body.enabled,
            admin_email=operator.email,
            reason=body.reason,
        )
    except ValueError:
        raise HTTPException(
            status_code=404,
            detail={"error": {"code": "dlp_rule_not_found", "message": "DLP rule not found"}},
        )
    except RegexValidationError as e:
        raise HTTPException(
            status_code=422,
            detail={"error": {"code": e.code, "message": e.message}},
        )
    from app.alerting.service import fire_alert
    await fire_alert("config_change", {"entity_type": "dlp_rule", "admin_user": operator.email})
    return {"rule": _rule_to_dict(rule)}


@router.get("/policy-matrix")
async def get_policy_matrix_endpoint(
    operator: SSOUser = Depends(require_role("gateway_admin", "dlp_admin", "config_viewer")),
    db: AsyncSession = Depends(get_db),
):
    overrides = await get_dlp_policy_matrix(db)
    source = "db" if overrides else "env"

    if not overrides:
        # Return hardcoded defaults for display
        from app.dlp.policy import _CLOUD_BLOCK, _LOCAL_BLOCK, PROVIDER_CLOUD, PROVIDER_LOCAL

        categories = ["SECRETS", "PII", "SENSITIVE_NATIONAL_ID", "FINANCIAL", "INTERNAL"]
        defaults = []
        for cat in categories:
            for ptype, block_set in [(PROVIDER_CLOUD, _CLOUD_BLOCK), (PROVIDER_LOCAL, _LOCAL_BLOCK)]:
                defaults.append({
                    "provider_type": ptype,
                    "category": cat,
                    "action": "BLOCK" if cat in block_set else "WARN",
                })
        return {"overrides": defaults, "source": source}

    return {
        "overrides": [_override_to_dict(o) for o in overrides],
        "source": source,
    }


@router.put("/policy-matrix")
async def upsert_policy_override_endpoint(
    body: UpsertPolicyOverrideRequest,
    operator: SSOUser = Depends(require_role("gateway_admin", "dlp_admin")),
    db: AsyncSession = Depends(get_db),
):
    from app.admin_config.approval_service import create_approval_request, requires_approval_async
    from app.dlp.policy import _BLOCK_BY_PROVIDER, _CLOUD_BLOCK

    # Check if this change requires approval (weakening BLOCK → ALLOW/WARN)
    # Determine current action for this cell
    existing = await get_dlp_policy_matrix(db)
    current_entry = next(
        (o for o in existing if o.provider_type == body.provider_type and o.category == body.category),
        None,
    )
    current_action = current_entry.action if current_entry and hasattr(current_entry, 'action') else (
        "BLOCK" if body.category in _BLOCK_BY_PROVIDER.get(body.provider_type, _CLOUD_BLOCK) else "WARN"
    )

    old_values = {"action": current_action}
    new_values = {"action": body.action}

    if await requires_approval_async("dlp_policy_override", old_values, new_values):
        req = await create_approval_request(
            db,
            entity_type="dlp_policy_override",
            entity_id=current_entry.id if current_entry and hasattr(current_entry, 'id') else None,
            action="update",
            proposed_changes={
                "provider_type": body.provider_type,
                "category": body.category,
                "action": body.action,
            },
            requested_by=operator.email,
            reason=body.reason,
        )
        return JSONResponse(
            status_code=202,
            content={
                "approval_required": True,
                "approval_request_id": str(req.id),
                "message": "This change requires approval from another administrator.",
            },
        )

    override = await upsert_dlp_policy_override(
        db,
        provider_type=body.provider_type,
        category=body.category,
        action=body.action,
        admin_email=operator.email,
        reason=body.reason,
    )
    from app.alerting.service import fire_alert
    await fire_alert("config_change", {"entity_type": "dlp_policy_override", "admin_user": operator.email})
    return {"override": _override_to_dict(override)}


@router.post("/test")
async def test_regex_endpoint(
    body: TestRegexRequest,
    operator: SSOUser = Depends(require_role("gateway_admin", "dlp_admin")),
):
    # Validate first (static ReDoS analysis)
    try:
        validate_regex(body.pattern)
    except RegexValidationError as e:
        return {"valid": False, "error": {"code": e.code, "message": e.message}}

    # Run test with timeout
    result = run_regex_test(body.pattern, body.sample_text)
    return {"valid": True, **result}


@router.post("/seed")
async def seed_rules(
    operator: SSOUser = Depends(require_role("gateway_admin", "dlp_admin")),
    db: AsyncSession = Depends(get_db),
):
    count = await seed_dlp_rules(db, admin_email=operator.email)
    return {"seeded_count": count}
