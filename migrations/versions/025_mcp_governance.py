"""MCP governance tables: mcp_servers, mcp_tool_policies, audit_records MCP columns

Revision ID: 025
Revises: 024
Create Date: 2026-06-22
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB, UUID

revision = "025"
down_revision = "024"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # MCP Server Registry
    op.create_table(
        "mcp_servers",
        sa.Column("id", UUID(as_uuid=True), primary_key=True),
        sa.Column("name", sa.String(100), nullable=False, unique=True),
        sa.Column("url", sa.String(500), nullable=False),
        sa.Column("transport", sa.String(20), nullable=False, server_default="http_sse"),
        sa.Column("trust_level", sa.String(20), nullable=False, server_default="external"),
        sa.Column("data_classification", sa.String(50), nullable=False, server_default="confidential"),
        sa.Column("owner", sa.String(255), nullable=False),
        sa.Column("capabilities", JSONB, nullable=True),
        sa.Column("tool_schemas_hash", sa.String(64), nullable=True),
        sa.Column("max_result_size_bytes", sa.Integer, nullable=False, server_default="10485760"),
        sa.Column("enabled", sa.Boolean, nullable=False, server_default=sa.text("true")),
        sa.Column("credential_env_key", sa.String(100), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
    )

    # MCP Tool Access Policies
    op.create_table(
        "mcp_tool_policies",
        sa.Column("id", UUID(as_uuid=True), primary_key=True),
        sa.Column("client_id", UUID(as_uuid=True), sa.ForeignKey("clients.id"), nullable=False),
        sa.Column(
            "server_id",
            UUID(as_uuid=True),
            sa.ForeignKey("mcp_servers.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("tool_name", sa.String(200), nullable=True),
        sa.Column("action", sa.String(10), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.UniqueConstraint(
            "client_id", "server_id", "tool_name",
            name="uq_mcp_policy_client_server_tool",
        ),
    )
    op.create_index("ix_mcp_policy_client", "mcp_tool_policies", ["client_id"])
    op.create_index("ix_mcp_policy_server", "mcp_tool_policies", ["server_id"])

    # Extend audit_records with MCP fields
    op.add_column("audit_records", sa.Column("mcp_server_id", sa.String(36), nullable=True))
    op.add_column("audit_records", sa.Column("mcp_tool_name", sa.String(200), nullable=True))
    op.add_column("audit_records", sa.Column("mcp_params_hash", sa.String(64), nullable=True))
    op.add_column("audit_records", sa.Column("mcp_result_status", sa.String(20), nullable=True))
    op.create_index("ix_audit_mcp_server", "audit_records", ["mcp_server_id"], postgresql_where=sa.text("mcp_server_id IS NOT NULL"))


def downgrade() -> None:
    op.drop_index("ix_audit_mcp_server", table_name="audit_records")
    op.drop_column("audit_records", "mcp_result_status")
    op.drop_column("audit_records", "mcp_params_hash")
    op.drop_column("audit_records", "mcp_tool_name")
    op.drop_column("audit_records", "mcp_server_id")
    op.drop_index("ix_mcp_policy_server", table_name="mcp_tool_policies")
    op.drop_index("ix_mcp_policy_client", table_name="mcp_tool_policies")
    op.drop_table("mcp_tool_policies")
    op.drop_table("mcp_servers")
