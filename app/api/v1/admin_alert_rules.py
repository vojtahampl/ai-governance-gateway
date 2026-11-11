"""Custom alert rules admin endpoints — CRUD for per-request rule engine."""

import logging
import uuid

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.admin_config.config_store import get_config_store
from app.admin_config.models import AlertRule, ConfigChangeLog
from app.alerting.rule_engine import validate_conditions
from app.auth.sso import SSOUser, require_role
from app.database import get_db

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/v1/admin/alerting/rules", tags=["admin-alert-rules"])


def _validate_webhook_target(url: str | None) -> None:
    """Odmitne webhook, ktery miri do privatniho rozsahu.

    Kontrola bezi i pri odesilani (DNS se muze zmenit), ale ohlasit chybu uz
    pri konfiguraci je uzitecnejsi: jinak se admin dozvi az z logu, ze se jeho
    alerty nikam neposilaji.
    """
    if not url:
        return
    from app.config.settings import get_settings
    from app.security.ssrf import SSRFValidationError, validate_url_format

    if get_settings().alerting_allow_private_webhook:
        return
    try:
        validate_url_format(url)
    except SSRFValidationError as exc:
        raise HTTPException(
            status_code=422,
            detail={"error": {"code": "invalid_webhook_url", "message": str(exc)}},
        ) from exc



class AlertRuleRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=100)
    description: str | None = None
    severity: str = Field(..., pattern="^(critical|high|medium|low)$")
    condition_type: str = Field(default="per_request", pattern="^(per_request|threshold)$")
    conditions: list[dict] = Field(..., min_length=1, max_length=10)
    webhook_url: str | None = Field(default=None, max_length=500)
    reason: str | None = Field(default=None, max_length=500)


def _rule_to_dict(rule: AlertRule) -> dict:
    return {
        "id": str(rule.id),
        "name": rule.name,
        "description": rule.description,
        "enabled": rule.enabled,
        "severity": rule.severity,
        "condition_type": rule.condition_type,
        "conditions": rule.conditions,
        "webhook_url": rule.webhook_url,
        "created_by": rule.created_by,
        "created_at": rule.created_at.isoformat() if rule.created_at else None,
        "updated_at": rule.updated_at.isoformat() if rule.updated_at else None,
    }


@router.get("")
async def list_alert_rules(
    operator: SSOUser = Depends(require_role("gateway_admin", "config_viewer")),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(select(AlertRule).order_by(AlertRule.name))
    rules = result.scalars().all()
    return {"rules": [_rule_to_dict(r) for r in rules]}


@router.post("")
async def create_alert_rule(
    body: AlertRuleRequest,
    operator: SSOUser = Depends(require_role("gateway_admin")),
    db: AsyncSession = Depends(get_db),
):
    errors = validate_conditions(body.conditions)
    if errors:
        raise HTTPException(status_code=422, detail={"errors": errors})

    # Check name uniqueness
    existing = await db.execute(select(AlertRule).where(AlertRule.name == body.name))
    if existing.scalar_one_or_none() is not None:
        raise HTTPException(status_code=409, detail=f"Alert rule with name '{body.name}' already exists")

    _validate_webhook_target(body.webhook_url)

    rule = AlertRule(
        name=body.name,
        description=body.description,
        enabled=True,
        severity=body.severity,
        condition_type=body.condition_type,
        conditions=body.conditions,
        webhook_url=body.webhook_url,
        created_by=operator.email,
    )
    db.add(rule)
    await db.flush()  # get generated id

    db.add(ConfigChangeLog(
        entity_type="alert_rule",
        entity_id=rule.id,
        action="create",
        admin_user_id=operator.email,
        changes={"name": body.name, "severity": body.severity, "condition_type": body.condition_type},
        reason=body.reason,
    ))
    await db.commit()
    await db.refresh(rule)

    store = get_config_store()
    store.invalidate("alert_rules")

    from app.alerting.service import fire_alert
    await fire_alert("config_change", {"entity_type": "alert_rule", "action": "create", "admin_user": operator.email})

    return _rule_to_dict(rule)


@router.put("/{rule_id}")
async def update_alert_rule(
    rule_id: uuid.UUID,
    body: AlertRuleRequest,
    operator: SSOUser = Depends(require_role("gateway_admin")),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(select(AlertRule).where(AlertRule.id == rule_id))
    rule = result.scalar_one_or_none()
    if rule is None:
        raise HTTPException(status_code=404, detail=f"Alert rule '{rule_id}' not found")

    errors = validate_conditions(body.conditions)
    if errors:
        raise HTTPException(status_code=422, detail={"errors": errors})

    # Check name uniqueness if name is changing
    if body.name != rule.name:
        existing = await db.execute(select(AlertRule).where(AlertRule.name == body.name))
        if existing.scalar_one_or_none() is not None:
            raise HTTPException(status_code=409, detail=f"Alert rule with name '{body.name}' already exists")

    changes: dict = {}
    if body.name != rule.name:
        changes["name"] = {"old": rule.name, "new": body.name}
        rule.name = body.name
    if body.description != rule.description:
        changes["description"] = {"old": rule.description, "new": body.description}
        rule.description = body.description
    if body.severity != rule.severity:
        changes["severity"] = {"old": rule.severity, "new": body.severity}
        rule.severity = body.severity
    if body.condition_type != rule.condition_type:
        changes["condition_type"] = {"old": rule.condition_type, "new": body.condition_type}
        rule.condition_type = body.condition_type
    if body.conditions != rule.conditions:
        changes["conditions"] = {"old": rule.conditions, "new": body.conditions}
        rule.conditions = body.conditions
    _validate_webhook_target(body.webhook_url)
    if body.webhook_url != rule.webhook_url:
        changes["webhook_url"] = {"old": rule.webhook_url, "new": body.webhook_url}
        rule.webhook_url = body.webhook_url

    if changes:
        db.add(ConfigChangeLog(
            entity_type="alert_rule",
            entity_id=rule.id,
            action="update",
            admin_user_id=operator.email,
            changes=changes,
            reason=body.reason,
        ))
        await db.commit()
        await db.refresh(rule)

        store = get_config_store()
        store.invalidate("alert_rules")

        from app.alerting.service import fire_alert
        await fire_alert("config_change", {"entity_type": "alert_rule", "action": "update", "admin_user": operator.email})

    return _rule_to_dict(rule)


@router.delete("/{rule_id}")
async def delete_alert_rule(
    rule_id: uuid.UUID,
    operator: SSOUser = Depends(require_role("gateway_admin")),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(select(AlertRule).where(AlertRule.id == rule_id))
    rule = result.scalar_one_or_none()
    if rule is None:
        raise HTTPException(status_code=404, detail=f"Alert rule '{rule_id}' not found")

    db.add(ConfigChangeLog(
        entity_type="alert_rule",
        entity_id=rule.id,
        action="delete",
        admin_user_id=operator.email,
        changes={"name": rule.name},
        reason=None,
    ))
    await db.delete(rule)
    await db.commit()

    store = get_config_store()
    store.invalidate("alert_rules")

    from app.alerting.service import fire_alert
    await fire_alert("config_change", {"entity_type": "alert_rule", "action": "delete", "admin_user": operator.email})

    return {"deleted": str(rule_id)}


@router.post("/{rule_id}/test")
async def test_alert_rule(
    rule_id: uuid.UUID,
    operator: SSOUser = Depends(require_role("gateway_admin")),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(select(AlertRule).where(AlertRule.id == rule_id))
    rule = result.scalar_one_or_none()
    if rule is None:
        raise HTTPException(status_code=404, detail=f"Alert rule '{rule_id}' not found")

    from app.alerting.service import fire_test_alert
    event_type = f"custom_rule:{rule.name.lower().replace(' ', '_')}"
    test_result = await fire_test_alert(event_type=event_type)
    return {"rule_id": str(rule_id), "rule_name": rule.name, "event_type": event_type, "result": test_result}
