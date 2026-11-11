"""Rule engine for custom alert rules — evaluates conditions against request context."""

import logging
from datetime import datetime, timezone

logger = logging.getLogger(__name__)

# Allowed fields and their types for validation
ALLOWED_FIELDS = {
    "model_requested": "string",
    "provider_used": "string",
    "client_id": "string",
    "use_case": "string",
    "data_region": "string",
    "status": "string",
    "security_risk_level": "string",
    "total_tokens": "int",
    "prompt_tokens": "int",
    "completion_tokens": "int",
    "hour_of_day": "int",
    "latency_ms": "int",
    "tpd_usage": "int",    # threshold only — daily token usage
    "rpm_usage": "int",    # threshold only — current minute requests
}

STRING_OPERATORS = {"eq", "neq", "in", "not_in", "contains"}
INT_OPERATORS = {"eq", "neq", "gt", "gte", "lt", "lte", "between"}


def validate_conditions(conditions: list[dict]) -> list[str]:
    """Validate conditions, return list of errors (empty = valid)."""
    errors = []
    if not conditions or not isinstance(conditions, list):
        return ["conditions must be a non-empty list"]
    if len(conditions) > 10:
        return ["maximum 10 conditions per rule"]
    for i, cond in enumerate(conditions):
        field = cond.get("field")
        operator = cond.get("operator")
        if field not in ALLOWED_FIELDS:
            errors.append(
                f"condition[{i}]: unknown field '{field}', allowed: {list(ALLOWED_FIELDS.keys())}"
            )
            continue
        field_type = ALLOWED_FIELDS[field]
        valid_ops = STRING_OPERATORS if field_type == "string" else INT_OPERATORS
        if operator not in valid_ops:
            errors.append(
                f"condition[{i}]: invalid operator '{operator}' for {field_type} field '{field}'"
            )
    return errors


def _get_field_value(field: str, context: dict):
    """Extract field value from audit context dict."""
    if field == "hour_of_day":
        return datetime.now(timezone.utc).hour
    return context.get(field)


def _evaluate_condition(cond: dict, context: dict) -> bool:
    """Evaluate a single condition against context."""
    field = cond["field"]
    operator = cond["operator"]
    expected = cond["value"]
    actual = _get_field_value(field, context)

    if actual is None:
        return False

    if operator == "eq":
        return actual == expected
    if operator == "neq":
        return actual != expected
    if operator == "in":
        return actual in expected  # expected is a list
    if operator == "not_in":
        return actual not in expected
    if operator == "contains":
        return expected in str(actual)
    if operator == "gt":
        return actual > expected
    if operator == "gte":
        return actual >= expected
    if operator == "lt":
        return actual < expected
    if operator == "lte":
        return actual <= expected
    if operator == "between":
        return expected[0] <= actual <= expected[1]
    return False


def evaluate_rules(rules: list, context: dict) -> list[dict]:
    """Evaluate all rules against context. Returns list of matched rules with details."""
    matched = []
    for rule in rules:
        if not rule.get("enabled", True):
            continue
        if rule.get("condition_type") != "per_request":
            continue
        conditions = rule.get("conditions", [])
        if all(_evaluate_condition(c, context) for c in conditions):
            matched.append({
                "rule_id": str(rule["id"]),
                "rule_name": rule["name"],
                "severity": rule["severity"],
                "event_type": f"custom_rule:{rule['name'].lower().replace(' ', '_')}",
                "webhook_url": rule.get("webhook_url"),
            })
    return matched


async def load_alert_rules() -> list[dict]:
    """Load alert rules from DB via ConfigStore (cached 30s)."""
    from app.admin_config.config_store import get_config_store
    store = get_config_store()

    async def _loader():
        try:
            from sqlalchemy import select

            from app.admin_config.models import AlertRule
            from app.database import get_session_factory
            async with get_session_factory()() as db:
                result = await db.execute(
                    select(AlertRule).where(AlertRule.enabled.is_(True))
                )
                rows = result.scalars().all()
                return [
                    {
                        "id": r.id,
                        "name": r.name,
                        "severity": r.severity,
                        "condition_type": r.condition_type,
                        "conditions": r.conditions,
                        "webhook_url": r.webhook_url,
                        "enabled": r.enabled,
                    }
                    for r in rows
                ]
        except Exception as e:
            logger.warning("Failed to load alert rules: %s", e)
            return []

    return await store.get("alert_rules", _loader) or []
