"""
Unit tests for MCP governance data models.

Tests cover: model instantiation, default values, and field constraints.
These are pure unit tests — no database required.
"""

import uuid

from app.mcp.models import McpServer, McpToolPolicy


class TestMcpServerModel:
    """McpServer model field structure and explicit values.

    Note: SQLAlchemy mapped_column 'default' values are applied at flush/insert
    time, not at Python instantiation. We test explicit value assignment instead.
    """

    def test_explicit_transport(self):
        server = McpServer(
            name="test-server",
            url="https://mcp.example.com",
            owner="team-a",
            transport="http_sse",
        )
        assert server.transport == "http_sse"

    def test_explicit_trust_level(self):
        server = McpServer(
            name="test-server",
            url="https://mcp.example.com",
            owner="team-a",
            trust_level="external",
        )
        assert server.trust_level == "external"

    def test_explicit_data_classification(self):
        server = McpServer(
            name="test-server",
            url="https://mcp.example.com",
            owner="team-a",
            data_classification="confidential",
        )
        assert server.data_classification == "confidential"

    def test_explicit_max_result_size(self):
        server = McpServer(
            name="test-server",
            url="https://mcp.example.com",
            owner="team-a",
            max_result_size_bytes=10_485_760,
        )
        assert server.max_result_size_bytes == 10_485_760  # 10 MB

    def test_explicit_enabled(self):
        server = McpServer(
            name="test-server",
            url="https://mcp.example.com",
            owner="team-a",
            enabled=True,
        )
        assert server.enabled is True

    def test_custom_values(self):
        sid = uuid.uuid4()
        server = McpServer(
            id=sid,
            name="internal-mcp",
            url="https://internal.corp/mcp",
            transport="http",
            trust_level="internal",
            data_classification="public",
            owner="platform-team",
            credential_env_key="MCP_INTERNAL_KEY",
            max_result_size_bytes=1_048_576,
            enabled=False,
        )
        assert server.id == sid
        assert server.name == "internal-mcp"
        assert server.transport == "http"
        assert server.trust_level == "internal"
        assert server.data_classification == "public"
        assert server.credential_env_key == "MCP_INTERNAL_KEY"
        assert server.max_result_size_bytes == 1_048_576
        assert server.enabled is False

    def test_tablename(self):
        assert McpServer.__tablename__ == "mcp_servers"


class TestMcpToolPolicyModel:
    """McpToolPolicy model field structure."""

    def test_policy_fields(self):
        pid = uuid.uuid4()
        cid = uuid.uuid4()
        sid = uuid.uuid4()
        policy = McpToolPolicy(
            id=pid,
            client_id=cid,
            server_id=sid,
            tool_name="read_file",
            action="allow",
        )
        assert policy.id == pid
        assert policy.client_id == cid
        assert policy.server_id == sid
        assert policy.tool_name == "read_file"
        assert policy.action == "allow"

    def test_server_wide_policy_tool_name_none(self):
        """Server-wide policies have tool_name=None."""
        policy = McpToolPolicy(
            client_id=uuid.uuid4(),
            server_id=uuid.uuid4(),
            tool_name=None,
            action="allow",
        )
        assert policy.tool_name is None

    def test_tablename(self):
        assert McpToolPolicy.__tablename__ == "mcp_tool_policies"

    def test_deny_action(self):
        policy = McpToolPolicy(
            client_id=uuid.uuid4(),
            server_id=uuid.uuid4(),
            tool_name="dangerous_tool",
            action="deny",
        )
        assert policy.action == "deny"


# -- audit G2: credential_env_key may only name an MCP_CRED_* process var ------


def test_credential_env_key_rejects_arbitrary_secret():
    """A gateway_admin must not be able to forward AUDIT_HMAC_KEY (or any
    non-MCP_CRED_* process secret) to an external MCP URL (audit G2)."""
    import pytest
    from pydantic import ValidationError

    from app.api.v1.admin_mcp import RegisterServerRequest, UpdateServerRequest

    for forbidden in ["AUDIT_HMAC_KEY", "SECRET_KEY", "DATABASE_URL", "lowercase"]:
        with pytest.raises(ValidationError):
            RegisterServerRequest(
                name="x", url="https://mcp.example.com", owner="o",
                credential_env_key=forbidden,
            )
        with pytest.raises(ValidationError):
            UpdateServerRequest(credential_env_key=forbidden)


def test_credential_env_key_accepts_namespaced_and_none():
    from app.api.v1.admin_mcp import RegisterServerRequest

    assert RegisterServerRequest(
        name="x", url="https://mcp.example.com", owner="o",
        credential_env_key="MCP_CRED_SERVICENOW",
    ).credential_env_key == "MCP_CRED_SERVICENOW"
    assert RegisterServerRequest(
        name="x", url="https://mcp.example.com", owner="o",
    ).credential_env_key is None
