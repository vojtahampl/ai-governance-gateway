"""MCP Server Registry — CRUD + ConfigStore caching (INV-05)."""

import logging
import uuid

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.admin_config.config_store import get_config_store
from app.mcp.models import McpServer
from app.security.ssrf import validate_url_format

logger = logging.getLogger(__name__)

VALID_TRANSPORTS = ("http_sse", "http")
VALID_TRUST_LEVELS = ("internal", "external")


async def _load_servers_from_db(db: AsyncSession) -> dict[str, McpServer]:
    """Load all enabled MCP servers from DB, keyed by str(id)."""
    result = await db.execute(
        select(McpServer).where(McpServer.enabled.is_(True)).order_by(McpServer.name)
    )
    servers = result.scalars().all()
    return {str(s.id): s for s in servers}


async def get_server(server_id: str, db: AsyncSession) -> McpServer | None:
    """Get a registered MCP server by ID. Uses ConfigStore cache (60s TTL)."""
    store = get_config_store()
    servers = await store.get("mcp_servers", lambda: _load_servers_from_db(db))
    return servers.get(server_id)


async def get_all_servers(db: AsyncSession) -> list[McpServer]:
    """List all MCP servers (including disabled). Direct DB query, no cache."""
    result = await db.execute(select(McpServer).order_by(McpServer.name))
    return list(result.scalars().all())


async def register_server(
    *,
    name: str,
    url: str,
    transport: str = "http_sse",
    trust_level: str = "external",
    data_classification: str = "confidential",
    owner: str,
    credential_env_key: str | None = None,
    max_result_size_bytes: int = 10_485_760,
    db: AsyncSession,
) -> McpServer:
    """Register a new MCP server. Validates URL for SSRF (INV-08)."""
    if transport not in VALID_TRANSPORTS:
        raise ValueError(f"Invalid transport '{transport}'. Must be one of: {VALID_TRANSPORTS}")
    if trust_level not in VALID_TRUST_LEVELS:
        raise ValueError(f"Invalid trust_level '{trust_level}'. Must be one of: {VALID_TRUST_LEVELS}")

    # SSRF validation at registration time
    validate_url_format(url)

    server = McpServer(
        id=uuid.uuid4(),
        name=name,
        url=url,
        transport=transport,
        trust_level=trust_level,
        data_classification=data_classification,
        owner=owner,
        credential_env_key=credential_env_key,
        max_result_size_bytes=max_result_size_bytes,
    )
    db.add(server)
    await db.commit()
    await db.refresh(server)

    get_config_store().invalidate("mcp_servers")
    logger.info("Registered MCP server '%s' (id=%s, trust=%s)", name, server.id, trust_level)
    return server


async def update_server(
    server_id: str, updates: dict, db: AsyncSession
) -> McpServer:
    """Update an existing MCP server registration."""
    result = await db.execute(
        select(McpServer).where(McpServer.id == uuid.UUID(server_id))
    )
    server = result.scalar_one_or_none()
    if server is None:
        raise ValueError(f"MCP server '{server_id}' not found")

    if "url" in updates:
        validate_url_format(updates["url"])

    if "transport" in updates and updates["transport"] not in VALID_TRANSPORTS:
        raise ValueError(f"Invalid transport '{updates['transport']}'")
    if "trust_level" in updates and updates["trust_level"] not in VALID_TRUST_LEVELS:
        raise ValueError(f"Invalid trust_level '{updates['trust_level']}'")

    for field_name, value in updates.items():
        if hasattr(server, field_name) and field_name not in ("id", "created_at"):
            setattr(server, field_name, value)

    await db.commit()
    await db.refresh(server)
    get_config_store().invalidate("mcp_servers")
    return server


async def delete_server(server_id: str, db: AsyncSession) -> bool:
    """Delete an MCP server registration. Returns True if deleted."""
    result = await db.execute(
        select(McpServer).where(McpServer.id == uuid.UUID(server_id))
    )
    server = result.scalar_one_or_none()
    if server is None:
        return False

    await db.delete(server)
    await db.commit()
    get_config_store().invalidate("mcp_servers")
    logger.info("Deleted MCP server '%s' (id=%s)", server.name, server_id)
    return True
