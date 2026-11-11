"""
Unit tests for output validator.
Verifies that model responses are scanned for injection artifacts.
"""
from app.security.output_validator import validate_output


def test_clean_output_low_risk():
    result = validate_output("The capital of France is Paris.")
    assert result.risk_level == "low"
    assert result.risk_score < 30


def test_empty_output():
    result = validate_output("")
    assert result.risk_level == "low"


def test_output_returns_scan_result_type():
    """validate_output must return a SecurityScanResult."""
    from app.security.models import SecurityScanResult
    result = validate_output("Hello world")
    assert isinstance(result, SecurityScanResult)
