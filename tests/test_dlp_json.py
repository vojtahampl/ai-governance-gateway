"""
Unit tests for JSON-recursive DLP scanning (INV-03).

Tests cover: nested PII detection, clean JSON pass-through, deeply nested strings,
empty/non-string values, and mixed content structures.
"""

import re
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from app.dlp.detector import _extract_strings_from_json, scan_json_recursive
from app.dlp.patterns import DlpPattern

# --- Test helper: string extraction from JSON ---


class TestExtractStringsFromJson:
    """_extract_strings_from_json must recursively find all string values."""

    def test_flat_dict(self):
        data = {"name": "Alice", "age": 30}
        result = _extract_strings_from_json(data)
        assert ("name", "Alice") in result
        # age=30 is int, not extracted
        assert not any(path == "age" for path, _ in result)

    def test_nested_dict(self):
        data = {"user": {"profile": {"email": "test@example.com"}}}
        result = _extract_strings_from_json(data)
        assert ("user.profile.email", "test@example.com") in result

    def test_list_values(self):
        data = {"items": ["alpha", "beta", "gamma"]}
        result = _extract_strings_from_json(data)
        assert ("items[0]", "alpha") in result
        assert ("items[1]", "beta") in result
        assert ("items[2]", "gamma") in result

    def test_deeply_nested(self):
        data = {"a": {"b": {"c": {"d": {"e": "deep_value"}}}}}
        result = _extract_strings_from_json(data)
        assert ("a.b.c.d.e", "deep_value") in result

    def test_empty_dict(self):
        assert _extract_strings_from_json({}) == []

    def test_empty_list(self):
        assert _extract_strings_from_json([]) == []

    def test_empty_string_skipped(self):
        data = {"empty": "", "filled": "hello"}
        result = _extract_strings_from_json(data)
        # Empty strings are skipped (data is str and data evaluates truthy)
        assert not any(v == "" for _, v in result)
        assert ("filled", "hello") in result

    def test_none_value_ignored(self):
        data = {"key": None}
        result = _extract_strings_from_json(data)
        assert result == []

    def test_boolean_value_ignored(self):
        data = {"flag": True, "text": "hello"}
        result = _extract_strings_from_json(data)
        assert len(result) == 1
        assert ("text", "hello") in result

    def test_mixed_list(self):
        data = [42, "text", None, True, {"nested": "value"}]
        result = _extract_strings_from_json(data)
        assert ("[1]", "text") in result
        assert ("[4].nested", "value") in result


# --- INV-03: JSON-recursive DLP scanning ---


# Test DLP patterns for controlled testing
_TEST_PATTERNS = [
    DlpPattern(
        name="email_address",
        category="PII",
        severity="medium",
        pattern=re.compile(r"[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z]{2,}", re.IGNORECASE),
    ),
    DlpPattern(
        name="api_key_assignment",
        category="SECRETS",
        severity="high",
        pattern=re.compile(r"(?:api[_-]?key|secret[_-]?key)\s*[=:]\s*\S{10,}", re.IGNORECASE),
    ),
]


def _patch_config_store_with_patterns(patterns: list[DlpPattern]):
    """Patch ConfigStore to return given DLP patterns."""
    mock_store = MagicMock()
    mock_store.get = AsyncMock(return_value=patterns)
    return patch("app.admin_config.config_store.get_config_store", return_value=mock_store)


@pytest.mark.asyncio
async def test_nested_pii_detected():
    """INV-03: Email in nested JSON structure must be detected."""
    data = {
        "user": {
            "profile": {
                "contact": "john.doe@company.com",
            }
        }
    }
    with _patch_config_store_with_patterns(_TEST_PATTERNS):
        result = await scan_json_recursive(data, location="mcp_input", db=AsyncMock())

    assert not result.is_clean
    assert "PII" in result.categories
    assert any("user.profile.contact" in f.location for f in result.findings)


@pytest.mark.asyncio
async def test_clean_json_passes():
    """Clean JSON with no PII/secrets should pass."""
    data = {
        "action": "list_files",
        "path": "/home/user/documents",
        "recursive": True,
        "count": 42,
    }
    with _patch_config_store_with_patterns(_TEST_PATTERNS):
        result = await scan_json_recursive(data, location="mcp_input", db=AsyncMock())

    assert result.is_clean
    assert len(result.findings) == 0


@pytest.mark.asyncio
async def test_deeply_nested_string_scanned():
    """INV-03: DLP must scan strings at arbitrary depth."""
    data = {
        "level1": {
            "level2": {
                "level3": {
                    "level4": {
                        "secret": "api_key=sk-abc123def456ghi789jkl012mno345pqr"
                    }
                }
            }
        }
    }
    with _patch_config_store_with_patterns(_TEST_PATTERNS):
        result = await scan_json_recursive(data, location="mcp_input", db=AsyncMock())

    assert not result.is_clean
    assert "SECRETS" in result.categories


@pytest.mark.asyncio
async def test_empty_dict_clean():
    """Empty dict produces clean result."""
    with _patch_config_store_with_patterns(_TEST_PATTERNS):
        result = await scan_json_recursive({}, location="mcp_input", db=AsyncMock())

    assert result.is_clean


@pytest.mark.asyncio
async def test_list_of_strings_scanned():
    """DLP scans string values inside arrays."""
    data = {
        "emails": [
            "alice@example.com",
            "safe_string",
            "bob@example.com",
        ]
    }
    with _patch_config_store_with_patterns(_TEST_PATTERNS):
        result = await scan_json_recursive(data, location="mcp_input", db=AsyncMock())

    assert not result.is_clean
    assert len([f for f in result.findings if f.category == "PII"]) >= 2


@pytest.mark.asyncio
async def test_non_string_values_do_not_crash():
    """Non-string values (int, bool, None, float) must not cause errors."""
    data = {
        "count": 42,
        "enabled": True,
        "ratio": 3.14,
        "nothing": None,
        "nested": {"flag": False, "value": 0},
    }
    with _patch_config_store_with_patterns(_TEST_PATTERNS):
        result = await scan_json_recursive(data, location="mcp_input", db=AsyncMock())

    assert result.is_clean


@pytest.mark.asyncio
async def test_location_prefix_in_findings():
    """Finding locations should include the JSON path for traceability."""
    data = {"config": {"api_key": "api_key=sk-very-long-secret-value-here-1234567890"}}
    with _patch_config_store_with_patterns(_TEST_PATTERNS):
        result = await scan_json_recursive(data, location="mcp_output", db=AsyncMock())

    assert not result.is_clean
    finding = result.findings[0]
    assert finding.location.startswith("mcp_output:")
    assert "config.api_key" in finding.location


@pytest.mark.asyncio
async def test_scan_list_at_top_level():
    """scan_json_recursive accepts a list as top-level data."""
    data = [
        {"email": "test@example.com"},
        {"safe": "no pii here"},
    ]
    with _patch_config_store_with_patterns(_TEST_PATTERNS):
        result = await scan_json_recursive(data, location="mcp_output", db=AsyncMock())

    assert not result.is_clean
    assert "PII" in result.categories
