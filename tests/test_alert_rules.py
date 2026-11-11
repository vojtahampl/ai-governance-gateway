"""Unit tests for alert rule engine — validate_conditions, evaluate_rules, _evaluate_condition."""

from datetime import datetime, timezone

from app.alerting.rule_engine import (
    _evaluate_condition,
    _get_field_value,
    evaluate_rules,
    validate_conditions,
)

# ---------------------------------------------------------------------------
# validate_conditions
# ---------------------------------------------------------------------------

def test_validate_conditions_valid():
    conditions = [{"field": "model_requested", "operator": "eq", "value": "gpt-4"}]
    errors = validate_conditions(conditions)
    assert errors == []


def test_validate_conditions_empty_list():
    errors = validate_conditions([])
    assert len(errors) == 1
    assert "non-empty list" in errors[0]


def test_validate_conditions_not_a_list():
    errors = validate_conditions(None)
    assert len(errors) == 1
    assert "non-empty list" in errors[0]


def test_validate_conditions_too_many():
    conditions = [{"field": "model_requested", "operator": "eq", "value": "x"} for _ in range(11)]
    errors = validate_conditions(conditions)
    assert len(errors) == 1
    assert "maximum 10" in errors[0]


def test_validate_conditions_unknown_field():
    conditions = [{"field": "unknown_field", "operator": "eq", "value": "x"}]
    errors = validate_conditions(conditions)
    assert len(errors) == 1
    assert "unknown field" in errors[0]
    assert "unknown_field" in errors[0]


def test_validate_conditions_invalid_operator_for_string():
    conditions = [{"field": "model_requested", "operator": "gt", "value": "x"}]
    errors = validate_conditions(conditions)
    assert len(errors) == 1
    assert "invalid operator" in errors[0]
    assert "gt" in errors[0]


def test_validate_conditions_invalid_operator_for_int():
    conditions = [{"field": "total_tokens", "operator": "contains", "value": 100}]
    errors = validate_conditions(conditions)
    assert len(errors) == 1
    assert "invalid operator" in errors[0]
    assert "contains" in errors[0]


def test_validate_conditions_valid_int_operators():
    for op in ("eq", "neq", "gt", "gte", "lt", "lte", "between"):
        value = [0, 100] if op == "between" else 100
        conditions = [{"field": "total_tokens", "operator": op, "value": value}]
        errors = validate_conditions(conditions)
        assert errors == [], f"Expected no errors for operator '{op}'"


def test_validate_conditions_valid_string_operators():
    for op in ("eq", "neq", "in", "not_in", "contains"):
        value = ["a", "b"] if op in ("in", "not_in") else "x"
        conditions = [{"field": "model_requested", "operator": op, "value": value}]
        errors = validate_conditions(conditions)
        assert errors == [], f"Expected no errors for operator '{op}'"


def test_validate_conditions_max_10_exactly():
    conditions = [{"field": "model_requested", "operator": "eq", "value": "x"} for _ in range(10)]
    errors = validate_conditions(conditions)
    assert errors == []


def test_validate_conditions_multiple_errors():
    conditions = [
        {"field": "bad_field_1", "operator": "eq", "value": "x"},
        {"field": "bad_field_2", "operator": "eq", "value": "x"},
    ]
    errors = validate_conditions(conditions)
    assert len(errors) == 2


# ---------------------------------------------------------------------------
# _evaluate_condition — all operators
# ---------------------------------------------------------------------------

def test_evaluate_condition_eq_true():
    cond = {"field": "model_requested", "operator": "eq", "value": "gpt-4"}
    assert _evaluate_condition(cond, {"model_requested": "gpt-4"}) is True


def test_evaluate_condition_eq_false():
    cond = {"field": "model_requested", "operator": "eq", "value": "gpt-4"}
    assert _evaluate_condition(cond, {"model_requested": "claude-3"}) is False


def test_evaluate_condition_neq_true():
    cond = {"field": "model_requested", "operator": "neq", "value": "gpt-4"}
    assert _evaluate_condition(cond, {"model_requested": "claude-3"}) is True


def test_evaluate_condition_neq_false():
    cond = {"field": "model_requested", "operator": "neq", "value": "gpt-4"}
    assert _evaluate_condition(cond, {"model_requested": "gpt-4"}) is False


def test_evaluate_condition_in_true():
    cond = {"field": "model_requested", "operator": "in", "value": ["gpt-4", "claude-3"]}
    assert _evaluate_condition(cond, {"model_requested": "gpt-4"}) is True


def test_evaluate_condition_in_false():
    cond = {"field": "model_requested", "operator": "in", "value": ["gpt-4", "claude-3"]}
    assert _evaluate_condition(cond, {"model_requested": "ollama"}) is False


def test_evaluate_condition_not_in_true():
    cond = {"field": "model_requested", "operator": "not_in", "value": ["gpt-4", "claude-3"]}
    assert _evaluate_condition(cond, {"model_requested": "ollama"}) is True


def test_evaluate_condition_not_in_false():
    cond = {"field": "model_requested", "operator": "not_in", "value": ["gpt-4", "claude-3"]}
    assert _evaluate_condition(cond, {"model_requested": "gpt-4"}) is False


def test_evaluate_condition_contains_true():
    cond = {"field": "model_requested", "operator": "contains", "value": "gpt"}
    assert _evaluate_condition(cond, {"model_requested": "gpt-4-turbo"}) is True


def test_evaluate_condition_contains_false():
    cond = {"field": "model_requested", "operator": "contains", "value": "gpt"}
    assert _evaluate_condition(cond, {"model_requested": "claude-3"}) is False


def test_evaluate_condition_gt_true():
    cond = {"field": "total_tokens", "operator": "gt", "value": 100}
    assert _evaluate_condition(cond, {"total_tokens": 200}) is True


def test_evaluate_condition_gt_false():
    cond = {"field": "total_tokens", "operator": "gt", "value": 100}
    assert _evaluate_condition(cond, {"total_tokens": 50}) is False


def test_evaluate_condition_gte_true():
    cond = {"field": "total_tokens", "operator": "gte", "value": 100}
    assert _evaluate_condition(cond, {"total_tokens": 100}) is True


def test_evaluate_condition_gte_false():
    cond = {"field": "total_tokens", "operator": "gte", "value": 100}
    assert _evaluate_condition(cond, {"total_tokens": 99}) is False


def test_evaluate_condition_lt_true():
    cond = {"field": "total_tokens", "operator": "lt", "value": 100}
    assert _evaluate_condition(cond, {"total_tokens": 50}) is True


def test_evaluate_condition_lt_false():
    cond = {"field": "total_tokens", "operator": "lt", "value": 100}
    assert _evaluate_condition(cond, {"total_tokens": 100}) is False


def test_evaluate_condition_lte_true():
    cond = {"field": "total_tokens", "operator": "lte", "value": 100}
    assert _evaluate_condition(cond, {"total_tokens": 100}) is True


def test_evaluate_condition_lte_false():
    cond = {"field": "total_tokens", "operator": "lte", "value": 100}
    assert _evaluate_condition(cond, {"total_tokens": 101}) is False


def test_evaluate_condition_between_true():
    cond = {"field": "total_tokens", "operator": "between", "value": [50, 200]}
    assert _evaluate_condition(cond, {"total_tokens": 100}) is True


def test_evaluate_condition_between_boundary_low():
    cond = {"field": "total_tokens", "operator": "between", "value": [50, 200]}
    assert _evaluate_condition(cond, {"total_tokens": 50}) is True


def test_evaluate_condition_between_boundary_high():
    cond = {"field": "total_tokens", "operator": "between", "value": [50, 200]}
    assert _evaluate_condition(cond, {"total_tokens": 200}) is True


def test_evaluate_condition_between_false():
    cond = {"field": "total_tokens", "operator": "between", "value": [50, 200]}
    assert _evaluate_condition(cond, {"total_tokens": 300}) is False


def test_evaluate_condition_none_value_returns_false():
    cond = {"field": "model_requested", "operator": "eq", "value": "gpt-4"}
    assert _evaluate_condition(cond, {}) is False


def test_evaluate_condition_none_explicit_returns_false():
    cond = {"field": "model_requested", "operator": "eq", "value": "gpt-4"}
    assert _evaluate_condition(cond, {"model_requested": None}) is False


# ---------------------------------------------------------------------------
# hour_of_day field
# ---------------------------------------------------------------------------

def test_hour_of_day_field():
    """hour_of_day should return current UTC hour regardless of context."""
    current_hour = datetime.now(timezone.utc).hour
    cond = {"field": "hour_of_day", "operator": "gte", "value": 0}
    assert _evaluate_condition(cond, {}) is True

    cond_eq = {"field": "hour_of_day", "operator": "eq", "value": current_hour}
    assert _evaluate_condition(cond_eq, {}) is True


def test_get_field_value_hour_of_day():
    val = _get_field_value("hour_of_day", {})
    assert isinstance(val, int)
    assert 0 <= val <= 23


# ---------------------------------------------------------------------------
# evaluate_rules
# ---------------------------------------------------------------------------

_SAMPLE_RULE = {
    "id": "00000000-0000-0000-0000-000000000001",
    "name": "High Token Rule",
    "severity": "high",
    "condition_type": "per_request",
    "conditions": [{"field": "total_tokens", "operator": "gt", "value": 1000}],
    "webhook_url": None,
    "enabled": True,
}

_SAMPLE_CONTEXT = {
    "model_requested": "gpt-4",
    "provider_used": "openai",
    "client_id": "client-abc",
    "status": "success",
    "total_tokens": 2000,
    "prompt_tokens": 500,
    "completion_tokens": 1500,
    "latency_ms": 800,
}


def test_evaluate_rules_matching_rule():
    matched = evaluate_rules([_SAMPLE_RULE], _SAMPLE_CONTEXT)
    assert len(matched) == 1
    assert matched[0]["rule_name"] == "High Token Rule"
    assert matched[0]["severity"] == "high"
    assert matched[0]["event_type"] == "custom_rule:high_token_rule"


def test_evaluate_rules_non_matching_skipped():
    rule = {**_SAMPLE_RULE, "conditions": [{"field": "total_tokens", "operator": "gt", "value": 9999}]}
    matched = evaluate_rules([rule], _SAMPLE_CONTEXT)
    assert matched == []


def test_evaluate_rules_disabled_rule_skipped():
    rule = {**_SAMPLE_RULE, "enabled": False}
    matched = evaluate_rules([rule], _SAMPLE_CONTEXT)
    assert matched == []


def test_evaluate_rules_threshold_type_skipped():
    rule = {**_SAMPLE_RULE, "condition_type": "threshold"}
    matched = evaluate_rules([rule], _SAMPLE_CONTEXT)
    assert matched == []


def test_evaluate_rules_multiple_conditions_all_must_match():
    rule = {
        **_SAMPLE_RULE,
        "conditions": [
            {"field": "total_tokens", "operator": "gt", "value": 1000},
            {"field": "model_requested", "operator": "eq", "value": "gpt-4"},
        ],
    }
    matched = evaluate_rules([rule], _SAMPLE_CONTEXT)
    assert len(matched) == 1


def test_evaluate_rules_multiple_conditions_one_fails():
    rule = {
        **_SAMPLE_RULE,
        "conditions": [
            {"field": "total_tokens", "operator": "gt", "value": 1000},
            {"field": "model_requested", "operator": "eq", "value": "claude-3"},  # won't match
        ],
    }
    matched = evaluate_rules([rule], _SAMPLE_CONTEXT)
    assert matched == []


def test_evaluate_rules_multiple_rules_multiple_matches():
    rule2 = {
        **_SAMPLE_RULE,
        "id": "00000000-0000-0000-0000-000000000002",
        "name": "GPT-4 Rule",
        "conditions": [{"field": "model_requested", "operator": "eq", "value": "gpt-4"}],
    }
    matched = evaluate_rules([_SAMPLE_RULE, rule2], _SAMPLE_CONTEXT)
    assert len(matched) == 2


def test_evaluate_rules_empty_rules_list():
    matched = evaluate_rules([], _SAMPLE_CONTEXT)
    assert matched == []


def test_evaluate_rules_event_type_formatting():
    rule = {**_SAMPLE_RULE, "name": "My Custom Rule"}
    matched = evaluate_rules([rule], _SAMPLE_CONTEXT)
    assert matched[0]["event_type"] == "custom_rule:my_custom_rule"


def test_evaluate_rules_webhook_url_included():
    rule = {**_SAMPLE_RULE, "webhook_url": "https://example.com/webhook"}
    matched = evaluate_rules([rule], _SAMPLE_CONTEXT)
    assert matched[0]["webhook_url"] == "https://example.com/webhook"


def test_evaluate_rules_no_webhook_url_is_none():
    matched = evaluate_rules([_SAMPLE_RULE], _SAMPLE_CONTEXT)
    assert matched[0]["webhook_url"] is None
