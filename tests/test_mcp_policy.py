"""
Unit tests for MCP Tool Access Policy engine (INV-01: deny-by-default).

Tests cover: deny-by-default, specific tool rules, server-wide rules,
and precedence (specific deny overrides server-wide allow).
"""

import uuid
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from app.mcp.policy import evaluate_mcp_access


def _make_policy(client_id: str, server_id: str, tool_name: str | None, action: str):
    """Create a mock McpToolPolicy object."""
    p = MagicMock()
    p.client_id = uuid.UUID(client_id)
    p.server_id = uuid.UUID(server_id)
    p.tool_name = tool_name
    p.action = action
    return p


# Fixed UUIDs for deterministic tests
CLIENT_A = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
SERVER_X = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
SERVER_Y = "cccccccc-cccc-cccc-cccc-cccccccccccc"


def _patch_config_store(policies: list):
    """Return a context manager that patches ConfigStore to return given policies."""
    mock_store = MagicMock()
    mock_store.get = AsyncMock(return_value=policies)
    return patch("app.mcp.policy.get_config_store", return_value=mock_store)


# --- INV-01: Deny by default ---


@pytest.mark.asyncio
async def test_deny_by_default_no_rules():
    """No matching rules at all -> DENY (INV-01)."""
    with _patch_config_store([]):
        result = await evaluate_mcp_access(CLIENT_A, SERVER_X, "read_file", AsyncMock())
    assert result == "deny"


@pytest.mark.asyncio
async def test_deny_by_default_unrelated_rules():
    """Rules exist but for a different client -> DENY."""
    other_client = "dddddddd-dddd-dddd-dddd-dddddddddddd"
    policies = [
        _make_policy(other_client, SERVER_X, None, "allow"),
    ]
    with _patch_config_store(policies):
        result = await evaluate_mcp_access(CLIENT_A, SERVER_X, "read_file", AsyncMock())
    assert result == "deny"


# --- Specific tool rule takes precedence ---


@pytest.mark.asyncio
async def test_specific_tool_allow():
    """Specific tool rule with action=allow grants access."""
    policies = [
        _make_policy(CLIENT_A, SERVER_X, "read_file", "allow"),
    ]
    with _patch_config_store(policies):
        result = await evaluate_mcp_access(CLIENT_A, SERVER_X, "read_file", AsyncMock())
    assert result == "allow"


@pytest.mark.asyncio
async def test_specific_tool_deny():
    """Specific tool rule with action=deny blocks access."""
    policies = [
        _make_policy(CLIENT_A, SERVER_X, "delete_all", "deny"),
    ]
    with _patch_config_store(policies):
        result = await evaluate_mcp_access(CLIENT_A, SERVER_X, "delete_all", AsyncMock())
    assert result == "deny"


# --- Server-wide rule ---


@pytest.mark.asyncio
async def test_server_wide_allow():
    """Server-wide rule (tool_name=None) with action=allow grants access to any tool."""
    policies = [
        _make_policy(CLIENT_A, SERVER_X, None, "allow"),
    ]
    with _patch_config_store(policies):
        result = await evaluate_mcp_access(CLIENT_A, SERVER_X, "any_tool", AsyncMock())
    assert result == "allow"


@pytest.mark.asyncio
async def test_server_wide_deny():
    """Server-wide deny blocks all tools on that server."""
    policies = [
        _make_policy(CLIENT_A, SERVER_X, None, "deny"),
    ]
    with _patch_config_store(policies):
        result = await evaluate_mcp_access(CLIENT_A, SERVER_X, "read_file", AsyncMock())
    assert result == "deny"


# --- Precedence: specific tool rule overrides server-wide ---


@pytest.mark.asyncio
async def test_specific_deny_overrides_server_wide_allow():
    """A specific deny for a tool overrides a server-wide allow (INV-01)."""
    policies = [
        _make_policy(CLIENT_A, SERVER_X, None, "allow"),          # server-wide: allow
        _make_policy(CLIENT_A, SERVER_X, "dangerous_tool", "deny"),  # specific: deny
    ]
    with _patch_config_store(policies):
        result = await evaluate_mcp_access(CLIENT_A, SERVER_X, "dangerous_tool", AsyncMock())
    assert result == "deny"


@pytest.mark.asyncio
async def test_specific_allow_overrides_server_wide_deny():
    """A specific allow for one tool overrides a server-wide deny."""
    policies = [
        _make_policy(CLIENT_A, SERVER_X, None, "deny"),           # server-wide: deny
        _make_policy(CLIENT_A, SERVER_X, "safe_tool", "allow"),   # specific: allow
    ]
    with _patch_config_store(policies):
        result = await evaluate_mcp_access(CLIENT_A, SERVER_X, "safe_tool", AsyncMock())
    assert result == "allow"


@pytest.mark.asyncio
async def test_server_wide_allow_applies_to_unspecified_tools():
    """Server-wide allow applies to tools without a specific rule."""
    policies = [
        _make_policy(CLIENT_A, SERVER_X, None, "allow"),
        _make_policy(CLIENT_A, SERVER_X, "dangerous_tool", "deny"),
    ]
    with _patch_config_store(policies):
        # "other_tool" has no specific rule -> falls through to server-wide allow
        result = await evaluate_mcp_access(CLIENT_A, SERVER_X, "other_tool", AsyncMock())
    assert result == "allow"


# --- Cross-server isolation ---


@pytest.mark.asyncio
async def test_policy_does_not_cross_servers():
    """Allow on SERVER_X does not grant access to SERVER_Y."""
    policies = [
        _make_policy(CLIENT_A, SERVER_X, None, "allow"),
    ]
    with _patch_config_store(policies):
        result = await evaluate_mcp_access(CLIENT_A, SERVER_Y, "read_file", AsyncMock())
    assert result == "deny"
