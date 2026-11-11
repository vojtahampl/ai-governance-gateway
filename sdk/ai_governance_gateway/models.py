"""Response models for AI Governance Gateway SDK."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class GatewayInfo:
    """Metadata returned by the gateway about the proxied call."""

    request_id: str
    mcp_server: str
    mcp_tool: str
    latency_ms: int


@dataclass(frozen=True)
class ToolCallResponse:
    """Successful MCP tool call result.

    Attributes:
        result: The tool's output (freeform JSON — dict, list, str, etc.).
        gateway: Gateway metadata (request ID, server name, latency).
        data_classification: Data classification from X-MCP-Data-Classification header.
        trust_level: Trust level from X-MCP-Trust-Level header.
    """

    result: Any
    gateway: GatewayInfo
    data_classification: str | None = None
    trust_level: str | None = None
