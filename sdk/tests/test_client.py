"""Tests for AI Governance Gateway SDK client."""

import pytest
import httpx
import respx

from ai_governance_gateway import (
    AsyncGatewayClient,
    DLPBlockedError,
    GatewayClient,
    GatewayError,
    PolicyDeniedError,
    ServerNotFoundError,
    ToolCallResponse,
)

BASE_URL = "https://gateway.test"
API_KEY = "gw-test-key-1234567890"
SERVER_ID = "550e8400-e29b-41d4-a716-446655440000"


def _success_response() -> dict:
    return {
        "result": {"employees": [{"name": "Jan Novak"}], "count": 1},
        "gateway": {
            "request_id": "req-123",
            "mcp_server": "HR System",
            "mcp_tool": "search_employees",
            "latency_ms": 42,
        },
    }


def _error_response(code: str, message: str) -> dict:
    return {
        "error": {
            "code": code,
            "message": message,
            "request_id": "req-err-456",
        }
    }


# ---------------------------------------------------------------------------
# Sync client tests
# ---------------------------------------------------------------------------


class TestGatewayClient:
    @respx.mock
    def test_call_tool_success(self):
        route = respx.post(f"{BASE_URL}/v1/mcp/{SERVER_ID}/tools/search_employees").mock(
            return_value=httpx.Response(
                200,
                json=_success_response(),
                headers={
                    "X-MCP-Data-Classification": "confidential",
                    "X-MCP-Trust-Level": "internal",
                },
            )
        )

        with GatewayClient(BASE_URL, API_KEY) as gw:
            result = gw.call_tool(SERVER_ID, "search_employees", {"query": "Jan"})

        assert isinstance(result, ToolCallResponse)
        assert result.result["count"] == 1
        assert result.gateway.request_id == "req-123"
        assert result.gateway.mcp_server == "HR System"
        assert result.gateway.latency_ms == 42
        assert result.data_classification == "confidential"
        assert result.trust_level == "internal"

        assert route.called
        request = route.calls[0].request
        assert request.headers["authorization"] == f"Bearer {API_KEY}"

    @respx.mock
    def test_call_tool_policy_denied(self):
        respx.post(f"{BASE_URL}/v1/mcp/{SERVER_ID}/tools/delete_employee").mock(
            return_value=httpx.Response(
                403,
                json=_error_response("MCP_POLICY_DENIED", "Access denied to delete_employee"),
            )
        )

        with GatewayClient(BASE_URL, API_KEY) as gw:
            with pytest.raises(PolicyDeniedError) as exc_info:
                gw.call_tool(SERVER_ID, "delete_employee", {"employee_id": "EMP-001"})

        assert "delete_employee" in exc_info.value.message
        assert exc_info.value.request_id == "req-err-456"

    @respx.mock
    def test_call_tool_dlp_blocked(self):
        respx.post(f"{BASE_URL}/v1/mcp/{SERVER_ID}/tools/search_employees").mock(
            return_value=httpx.Response(
                400,
                json=_error_response("MCP_DLP_BLOCKED", "Tool call blocked by DLP policy"),
            )
        )

        with GatewayClient(BASE_URL, API_KEY) as gw:
            with pytest.raises(DLPBlockedError):
                gw.call_tool(SERVER_ID, "search_employees")

    @respx.mock
    def test_call_tool_server_not_found(self):
        respx.post(f"{BASE_URL}/v1/mcp/nonexistent/tools/foo").mock(
            return_value=httpx.Response(
                404,
                json=_error_response("MCP_SERVER_NOT_FOUND", "MCP server not registered"),
            )
        )

        with GatewayClient(BASE_URL, API_KEY) as gw:
            with pytest.raises(ServerNotFoundError):
                gw.call_tool("nonexistent", "foo")

    @respx.mock
    def test_unknown_error_code_falls_back(self):
        respx.post(f"{BASE_URL}/v1/mcp/{SERVER_ID}/tools/foo").mock(
            return_value=httpx.Response(
                500,
                json=_error_response("SOME_NEW_ERROR", "Unknown error"),
            )
        )

        with GatewayClient(BASE_URL, API_KEY) as gw:
            with pytest.raises(GatewayError) as exc_info:
                gw.call_tool(SERVER_ID, "foo")

        assert exc_info.value.message == "Unknown error"

    @respx.mock
    def test_default_metadata_merged(self):
        route = respx.post(f"{BASE_URL}/v1/mcp/{SERVER_ID}/tools/test").mock(
            return_value=httpx.Response(200, json=_success_response())
        )

        with GatewayClient(BASE_URL, API_KEY, default_metadata={"agent_id": "bot-1"}) as gw:
            gw.call_tool(SERVER_ID, "test", {"x": 1}, metadata={"trace": "abc"})

        import json
        body = json.loads(route.calls[0].request.content)
        assert body["metadata"]["agent_id"] == "bot-1"
        assert body["metadata"]["trace"] == "abc"

    @respx.mock
    def test_no_metadata_when_empty(self):
        route = respx.post(f"{BASE_URL}/v1/mcp/{SERVER_ID}/tools/test").mock(
            return_value=httpx.Response(200, json=_success_response())
        )

        with GatewayClient(BASE_URL, API_KEY) as gw:
            gw.call_tool(SERVER_ID, "test")

        import json
        body = json.loads(route.calls[0].request.content)
        assert "metadata" not in body

    @respx.mock
    def test_params_default_empty(self):
        route = respx.post(f"{BASE_URL}/v1/mcp/{SERVER_ID}/tools/get_org_chart").mock(
            return_value=httpx.Response(200, json=_success_response())
        )

        with GatewayClient(BASE_URL, API_KEY) as gw:
            gw.call_tool(SERVER_ID, "get_org_chart")

        import json
        body = json.loads(route.calls[0].request.content)
        assert body["params"] == {}


# ---------------------------------------------------------------------------
# Async client tests
# ---------------------------------------------------------------------------


class TestAsyncGatewayClient:
    @respx.mock
    @pytest.mark.asyncio
    async def test_call_tool_success(self):
        respx.post(f"{BASE_URL}/v1/mcp/{SERVER_ID}/tools/query_revenue").mock(
            return_value=httpx.Response(
                200,
                json={
                    "result": {"quarter": "2026-Q2", "revenue_czk": 6800000},
                    "gateway": {
                        "request_id": "req-async-1",
                        "mcp_server": "Finance System",
                        "mcp_tool": "query_revenue",
                        "latency_ms": 15,
                    },
                },
                headers={"X-MCP-Trust-Level": "internal"},
            )
        )

        async with AsyncGatewayClient(BASE_URL, API_KEY) as gw:
            result = await gw.call_tool(SERVER_ID, "query_revenue", {"quarter": "2026-Q2"})

        assert result.result["revenue_czk"] == 6800000
        assert result.gateway.mcp_server == "Finance System"
        assert result.trust_level == "internal"

    @respx.mock
    @pytest.mark.asyncio
    async def test_call_tool_policy_denied(self):
        respx.post(f"{BASE_URL}/v1/mcp/{SERVER_ID}/tools/approve_payment").mock(
            return_value=httpx.Response(
                403,
                json=_error_response("MCP_POLICY_DENIED", "Denied"),
            )
        )

        async with AsyncGatewayClient(BASE_URL, API_KEY) as gw:
            with pytest.raises(PolicyDeniedError):
                await gw.call_tool(SERVER_ID, "approve_payment", {"payment_id": "PAY-1"})
