"""Tests for ReDoS validator — regex safety analysis."""

import pytest

from app.admin_config.regex_validator import (
    MAX_PATTERN_LENGTH,
    RegexValidationError,
    run_regex_test,
    validate_regex,
)


class TestValidateRegex:
    """Static regex validation (sre_parse layer)."""

    def test_simple_pattern_passes(self):
        compiled = validate_regex(r"\b[A-Z]{2}\d{2}\b")
        assert compiled is not None

    def test_email_pattern_passes(self):
        compiled = validate_regex(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}")
        assert compiled is not None

    def test_invalid_regex_rejected(self):
        with pytest.raises(RegexValidationError) as exc:
            validate_regex(r"[unclosed")
        assert exc.value.code == "invalid_regex"

    def test_pattern_too_long_rejected(self):
        with pytest.raises(RegexValidationError) as exc:
            validate_regex("a" * (MAX_PATTERN_LENGTH + 1))
        assert exc.value.code == "pattern_too_long"

    def test_excessive_nesting_rejected(self):
        """Deeply nested capturing groups should be rejected."""
        # 7 levels of capturing groups > MAX_NESTING_DEPTH (5)
        pattern = r"((((((((a))))))))"
        with pytest.raises(RegexValidationError) as exc:
            validate_regex(pattern)
        assert exc.value.code == "excessive_nesting"

    def test_excessive_repetition_rejected(self):
        """Pattern with 4+ quantifier groups should be rejected (max 3)."""
        with pytest.raises(RegexValidationError) as exc:
            validate_regex(r"a+b+c+d+")
        assert exc.value.code == "excessive_repetition"

    def test_three_repetitions_passes(self):
        """Exactly 3 repetitions (at limit) should pass."""
        compiled = validate_regex(r"a+b+c+")
        assert compiled is not None

    def test_null_bytes_stripped(self):
        """Null bytes in pattern should be silently stripped."""
        compiled = validate_regex("test\x00pattern")
        assert compiled is not None

    def test_moderate_nesting_passes(self):
        """Nesting within limits should pass."""
        pattern = r"(?:(?:a|b)+)"  # nesting depth 2
        compiled = validate_regex(pattern)
        assert compiled is not None

    def test_moderate_repetition_passes(self):
        """Few repetitions should pass."""
        pattern = r"\d{3}-\d{3}-\d{4}"  # 3 repetitions, exactly at limit
        compiled = validate_regex(pattern)
        assert compiled is not None


class TestRunRegexTest:
    """Runtime regex testing with timeout."""

    def test_simple_match(self):
        result = run_regex_test(r"\d{4}", "Phone: 1234")
        assert result["match_count"] == 1
        assert result["matches"][0]["text"] == "1234"
        assert not result["timed_out"]

    def test_no_match(self):
        result = run_regex_test(r"xyz", "Hello world")
        assert result["match_count"] == 0
        assert not result["timed_out"]

    def test_multiple_matches(self):
        result = run_regex_test(r"\b\d+\b", "a 1 b 22 c 333")
        assert result["match_count"] == 3

    def test_match_text_truncated(self):
        """Long matches should be truncated to 200 chars."""
        result = run_regex_test(r".+", "x" * 500)
        assert len(result["matches"][0]["text"]) <= 200

    def test_case_insensitive(self):
        result = run_regex_test(r"hello", "HELLO world")
        assert result["match_count"] == 1
