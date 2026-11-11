"""MCP Tool Access Policy engine — deny-by-default (INV-01).

Evaluates whether a client is allowed to call a specific tool on a specific MCP server.
Policy rules are cached via ConfigStore for performance.
"""

import logging
from typing import Literal

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.admin_config.config_store import get_config_store
from app.mcp.models import McpToolPolicy

logger = logging.getLogger(__name__)


async def _load_policies_from_db(db: AsyncSession) -> list[McpToolPolicy]:
    """Load all tool policies from DB."""
    result = await db.execute(select(McpToolPolicy))
    return list(result.scalars().all())


async def evaluate_mcp_access(
    client_id: str,
    server_id: str,
    tool_name: str,
    db: AsyncSession,
) -> Literal["allow", "deny"]:
    """Evaluate tool access for a client. Returns 'allow' or 'deny'.

    Resolution order (first match wins):
    1. Specific tool rule (client + server + tool_name)
    2. Server-wide rule (client + server + tool_name=NULL)
    3. Default: DENY (INV-01: deny-by-default)
    """
    store = get_config_store()
    policies = await store.get("mcp_tool_policies", lambda: _load_policies_from_db(db))

    # Look for specific tool rule first
    for p in policies:
        if (
            str(p.client_id) == client_id
            and str(p.server_id) == server_id
            and p.tool_name == tool_name
        ):
            logger.debug(
                "MCP policy match: client=%s server=%s tool=%s action=%s (specific)",
                client_id, server_id, tool_name, p.action,
            )
            return p.action  # type: ignore[return-value]

    # Look for server-wide rule
    for p in policies:
        if (
            str(p.client_id) == client_id
            and str(p.server_id) == server_id
            and p.tool_name is None
        ):
            logger.debug(
                "MCP policy match: client=%s server=%s tool=%s action=%s (server-wide)",
                client_id, server_id, tool_name, p.action,
            )
            return p.action  # type: ignore[return-value]

    # INV-01: No matching rule = DENY
    logger.info(
        "MCP policy DENY (no rule): client=%s server=%s tool=%s",
        client_id, server_id, tool_name,
    )
    return "deny"
