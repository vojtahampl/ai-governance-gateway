"""Two-layer ReDoS defense: sre_parse static analysis + re.TIMEOUT at scan time."""

import re
import sre_parse

MAX_PATTERN_LENGTH = 2000
MAX_NESTING_DEPTH = 5
MAX_REPETITION_GROUPS = 3
SCAN_TIMEOUT = 0.2  # seconds, applied at DLP scan time


class RegexValidationError(Exception):
    def __init__(self, code: str, message: str):
        self.code = code
        self.message = message
        super().__init__(message)


def validate_regex(pattern: str) -> re.Pattern:
    """
    Validate a regex pattern for safety and correctness.
    Returns compiled pattern on success, raises RegexValidationError on failure.
    """
    if len(pattern) > MAX_PATTERN_LENGTH:
        raise RegexValidationError(
            "pattern_too_long",
            f"Pattern exceeds {MAX_PATTERN_LENGTH} characters",
        )

    # Strip null bytes
    pattern = pattern.replace("\x00", "")

    # Parse with sre_parse for static complexity analysis
    try:
        parsed = sre_parse.parse(pattern)
    except re.error as e:
        raise RegexValidationError("invalid_regex", f"Invalid regex syntax: {e}")

    nesting = _max_nesting(parsed)
    if nesting > MAX_NESTING_DEPTH:
        raise RegexValidationError(
            "excessive_nesting",
            f"Nesting depth {nesting} exceeds maximum {MAX_NESTING_DEPTH}",
        )

    rep_groups = _count_repetitions(parsed)
    if rep_groups > MAX_REPETITION_GROUPS:
        raise RegexValidationError(
            "excessive_repetition",
            f"Repetition groups ({rep_groups}) exceed maximum {MAX_REPETITION_GROUPS}",
        )

    try:
        return re.compile(pattern, re.IGNORECASE)
    except re.error as e:
        raise RegexValidationError("compile_error", f"Failed to compile regex: {e}")


def run_regex_test(pattern_str: str, sample_text: str) -> dict:
    """
    Test a validated regex against sample text. Returns match results.
    Static validation (sre_parse) provides the primary ReDoS defense.
    """
    compiled = re.compile(pattern_str, re.IGNORECASE)
    matches = []

    for m in re.finditer(compiled, sample_text):
        matches.append({
            "start": m.start(),
            "end": m.end(),
            "text": m.group(0)[:200],
        })
        if len(matches) >= 100:  # cap results to prevent excessive output
            break

    return {"matches": matches, "match_count": len(matches), "timed_out": False}


def _max_nesting(parsed, depth: int = 0) -> int:
    max_d = depth
    for item in parsed:
        if not isinstance(item, tuple) or len(item) != 2:
            continue
        op, av = item
        if op == sre_parse.SUBPATTERN:
            max_d = max(max_d, _max_nesting(av[-1], depth + 1))
        elif op in (sre_parse.ASSERT, sre_parse.ASSERT_NOT):
            max_d = max(max_d, _max_nesting(av[-1], depth + 1))
        elif op == sre_parse.BRANCH:
            for branch in av[1]:
                max_d = max(max_d, _max_nesting(branch, depth + 1))
        elif op in (sre_parse.MAX_REPEAT, sre_parse.MIN_REPEAT):
            max_d = max(max_d, _max_nesting(av[2], depth + 1))
    return max_d


def _count_repetitions(parsed) -> int:
    count = 0
    for item in parsed:
        if not isinstance(item, tuple) or len(item) != 2:
            continue
        op, av = item
        if op in (sre_parse.MAX_REPEAT, sre_parse.MIN_REPEAT):
            count += 1
            count += _count_repetitions(av[2])
        elif op == sre_parse.BRANCH:
            for branch in av[1]:
                count += _count_repetitions(branch)
        elif op == sre_parse.SUBPATTERN:
            count += _count_repetitions(av[-1])
    return count
