"""
Unit tests for admin proxy helper functions.
Tests cover: message parsing, DLP scan integration, prompt building.
"""
from unittest.mock import patch

import pytest
from fastapi import HTTPException

from app.adapters.base import Message as AdapterMessage
from app.api.v1.admin import _build_prompt, _parse_messages, _run_dlp_scan
from app.dlp.patterns import PATTERNS


@pytest.fixture
def builtin_dlp_rules():
    """DLP na obsahove ceste je ted DB-backed (2.2).

    Testy overuji detekcni logiku, ne nacitani pravidel, takze se podstrci
    vestavena sada a DB se nepotrebuje.
    """
    async def _rules(_db):
        return list(PATTERNS)

    async def _no_overrides(_db):
        return None

    with patch("app.dlp.detector._load_dlp_rules_from_db", _rules), \
         patch("app.dlp.policy._load_policy_overrides_from_db", _no_overrides):
        from app.admin_config.config_store import get_config_store
        get_config_store().invalidate_all()
        yield object()
        get_config_store().invalidate_all()

# --- Message parsing ---

def test_parse_valid_messages():
    result = _parse_messages('[{"role": "user", "content": "Hello"}]', "req-1")
    assert len(result) == 1
    assert result[0].role == "user"
    assert result[0].content == "Hello"


def test_parse_multiple_messages():
    msgs = '[{"role": "system", "content": "Be helpful"}, {"role": "user", "content": "Hi"}]'
    result = _parse_messages(msgs, "req-1")
    assert len(result) == 2


def test_parse_invalid_json_raises_422():
    with pytest.raises(HTTPException) as exc_info:
        _parse_messages("not json", "req-1")
    assert exc_info.value.status_code == 422


def test_parse_empty_array_raises_422():
    with pytest.raises(HTTPException) as exc_info:
        _parse_messages("[]", "req-1")
    assert exc_info.value.status_code == 422


def test_parse_invalid_role_raises_422():
    with pytest.raises(HTTPException) as exc_info:
        _parse_messages('[{"role": "tool", "content": "data"}]', "req-1")
    assert exc_info.value.status_code == 422


def test_parse_empty_content_raises_422():
    with pytest.raises(HTTPException) as exc_info:
        _parse_messages('[{"role": "user", "content": ""}]', "req-1")
    assert exc_info.value.status_code == 422


# --- DLP scan ---

async def test_dlp_scan_allows_clean_text(builtin_dlp_rules):
    msgs = [AdapterMessage(role="user", content="What is the capital of France?")]
    verdict = await _run_dlp_scan(msgs, [], "cloud", "req-1", builtin_dlp_rules)
    assert verdict.action == "ALLOW"


async def test_dlp_scan_blocks_secrets(builtin_dlp_rules):
    msgs = [AdapterMessage(role="user", content="password=SuperSecret123!")]
    with pytest.raises(HTTPException) as exc_info:
        await _run_dlp_scan(msgs, [], "cloud", "req-1", builtin_dlp_rules)
    assert exc_info.value.status_code == 422
    assert "dlp_blocked" in str(exc_info.value.detail)


async def test_dlp_scan_warns_pii(builtin_dlp_rules):
    msgs = [AdapterMessage(role="user", content="Contact user@example.com")]
    verdict = await _run_dlp_scan(msgs, [], "cloud", "req-1", builtin_dlp_rules)
    assert verdict.action == "WARN"


async def test_dlp_scan_includes_file_text(builtin_dlp_rules):
    msgs = [AdapterMessage(role="user", content="Check this file")]
    file_texts = [("report.txt", "password=hunter2abc123!")]
    with pytest.raises(HTTPException):
        await _run_dlp_scan(msgs, file_texts, "cloud", "req-1", builtin_dlp_rules)


# --- Prompt building ---

def test_build_prompt_without_files():
    msgs = [AdapterMessage(role="user", content="Hello")]
    result = _build_prompt(msgs, [])
    assert result[0].role == "system"
    assert result[-1].role == "user"
    assert len(result) == 2  # system + user


def test_build_prompt_with_files():
    msgs = [AdapterMessage(role="user", content="Summarize")]
    file_texts = [("doc.txt", "Some document content")]
    result = _build_prompt(msgs, file_texts)
    # system + file context user + file context assistant + user
    assert len(result) == 4
    assert "Attached files" in result[1].content
    assert result[2].role == "assistant"
