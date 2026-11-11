"""Sync and async clients for AI Governance Gateway MCP proxy."""

from __future__ import annotations

from typing import Any

import httpx

from .exceptions import ERROR_CODE_MAP, GatewayError
from .models import GatewayInfo, ToolCallResponse


class _BaseClient:
    """Shared logic for sync and async gateway clients."""

    def __init__(
        self,
        base_url: str,
        api_key: str,
        *,
        timeout: float = 30.0,
        default_metadata: dict[str, Any] | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self._api_key = api_key
        self._timeout = timeout
        self._default_metadata = default_metadata or {}

    def _build_url(self, server_id: str, tool_name: str) -> str:
        return f"{self.base_url}/v1/mcp/{server_id}/tools/{tool_name}"

    def _build_headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self._api_key}"}

    def _build_body(
        self, params: dict[str, Any], metadata: dict[str, Any] | None
    ) -> dict[str, Any]:
        merged = {**self._default_metadata, **(metadata or {})}
        body: dict[str, Any] = {"params": params}
        if merged:
            body["metadata"] = merged
        return body

    def _parse_response(self, response: httpx.Response) -> ToolCallResponse:
        """Parse gateway response into ToolCallResponse or raise typed exception."""
        if response.status_code >= 400:
            try:
                body = response.json()
                err = body.get("error", body.get("detail", {}).get("error", {}))
                if isinstance(err, dict):
                    code = err.get("code", "INTERNAL_ERROR")
                    message = err.get("message", response.text)
                    request_id = err.get("request_id")
                else:
                    code, message, request_id = "INTERNAL_ERROR", response.text, None
            except Exception:
                code, message, request_id = "INTERNAL_ERROR", response.text, None

            exc_class = ERROR_CODE_MAP.get(code, GatewayError)
            raise exc_class(message=message, request_id=request_id)

        data = response.json()
        gw = data["gateway"]
        return ToolCallResponse(
            result=data["result"],
            gateway=GatewayInfo(
                request_id=gw["request_id"],
                mcp_server=gw["mcp_server"],
                mcp_tool=gw["mcp_tool"],
                latency_ms=gw["latency_ms"],
            ),
            data_classification=response.headers.get("X-MCP-Data-Classification"),
            trust_level=response.headers.get("X-MCP-Trust-Level"),
        )


class GatewayClient(_BaseClient):
    """Synchronous client for AI Governance Gateway MCP proxy.

    Usage::

        with GatewayClient("https://gateway.example.com", api_key="gw-xxx") as gw:
            result = gw.call_tool("server-id", "search_employees", {"query": "Jan"})
            print(result.result)
    """

    def __init__(
        self,
        base_url: str,
        api_key: str,
        *,
        timeout: float = 30.0,
        default_metadata: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(base_url, api_key, timeout=timeout, default_metadata=default_metadata)
        self._http = httpx.Client(
            timeout=self._timeout,
            headers=self._build_headers(),
        )

    def call_tool(
        self,
        server_id: str,
        tool_name: str,
        params: dict[str, Any] | None = None,
        *,
        metadata: dict[str, Any] | None = None,
    ) -> ToolCallResponse:
        """Call an MCP tool through the governance gateway.

        Args:
            server_id: Registered MCP server UUID.
            tool_name: Tool to invoke on the server.
            params: Tool input parameters.
            metadata: Optional per-call metadata (merged with default_metadata).

        Returns:
            ToolCallResponse with the tool result and gateway metadata.

        Raises:
            PolicyDeniedError: Tool call denied by policy.
            DLPBlockedError: Sensitive data detected by DLP.
            GatewayError: Any other gateway error.
        """
        response = self._http.post(
            self._build_url(server_id, tool_name),
            json=self._build_body(params or {}, metadata),
        )
        return self._parse_response(response)

    def close(self) -> None:
        self._http.close()

    def __enter__(self) -> GatewayClient:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


class AsyncGatewayClient(_BaseClient):
    """Asynchronous client for AI Governance Gateway MCP proxy.

    Usage::

        async with AsyncGatewayClient("https://gateway.example.com", api_key="gw-xxx") as gw:
            result = await gw.call_tool("server-id", "search_employees", {"query": "Jan"})
            print(result.result)
    """

    def __init__(
        self,
        base_url: str,
        api_key: str,
        *,
        timeout: float = 30.0,
        default_metadata: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(base_url, api_key, timeout=timeout, default_metadata=default_metadata)
        self._http = httpx.AsyncClient(
            timeout=self._timeout,
            headers=self._build_headers(),
        )

    async def call_tool(
        self,
        server_id: str,
        tool_name: str,
        params: dict[str, Any] | None = None,
        *,
        metadata: dict[str, Any] | None = None,
    ) -> ToolCallResponse:
        """Call an MCP tool through the governance gateway.

        Args:
            server_id: Registered MCP server UUID.
            tool_name: Tool to invoke on the server.
            params: Tool input parameters.
            metadata: Optional per-call metadata (merged with default_metadata).

        Returns:
            ToolCallResponse with the tool result and gateway metadata.

        Raises:
            PolicyDeniedError: Tool call denied by policy.
            DLPBlockedError: Sensitive data detected by DLP.
            GatewayError: Any other gateway error.
        """
        response = await self._http.post(
            self._build_url(server_id, tool_name),
            json=self._build_body(params or {}, metadata),
        )
        return self._parse_response(response)

    async def close(self) -> None:
        await self._http.aclose()

    async def __aenter__(self) -> AsyncGatewayClient:
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self.close()
