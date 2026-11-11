"""SQLAlchemy models for MCP governance tables."""

import uuid
from datetime import datetime

from sqlalchemy import (
    Boolean,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    UniqueConstraint,
    func,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.auth.models import Base


class McpServer(Base):
    """Registry of approved MCP servers that clients may access."""

    __tablename__ = "mcp_servers"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    name: Mapped[str] = mapped_column(String(100), nullable=False, unique=True)
    url: Mapped[str] = mapped_column(String(500), nullable=False)
    transport: Mapped[str] = mapped_column(
        String(20), nullable=False, default="http_sse"
    )  # "http_sse" | "http"
    trust_level: Mapped[str] = mapped_column(
        String(20), nullable=False, default="external"
    )  # "internal" | "external"
    data_classification: Mapped[str] = mapped_column(
        String(50), nullable=False, default="confidential"
    )
    owner: Mapped[str] = mapped_column(String(255), nullable=False)
    capabilities: Mapped[list | None] = mapped_column(JSONB, nullable=True)
    tool_schemas_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    max_result_size_bytes: Mapped[int] = mapped_column(
        Integer, nullable=False, default=10_485_760
    )  # 10 MB
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    credential_env_key: Mapped[str | None] = mapped_column(
        String(100), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )


class McpToolPolicy(Base):
    """Per-client allowlist/blocklist for MCP servers and tools."""

    __tablename__ = "mcp_tool_policies"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    client_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("clients.id"), nullable=False
    )
    server_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("mcp_servers.id", ondelete="CASCADE"), nullable=False
    )
    tool_name: Mapped[str | None] = mapped_column(
        String(200), nullable=True
    )  # NULL = all tools on this server
    action: Mapped[str] = mapped_column(
        String(10), nullable=False
    )  # "allow" | "deny"
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )

    __table_args__ = (
        UniqueConstraint(
            "client_id", "server_id", "tool_name",
            name="uq_mcp_policy_client_server_tool",
        ),
        Index("ix_mcp_policy_client", "client_id"),
        Index("ix_mcp_policy_server", "server_id"),
    )
