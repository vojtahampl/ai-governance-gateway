# AI Governance Gateway — Python SDK

Python client for [AI Governance Gateway](https://github.com/vojtahampl/ai-governance-gateway) MCP proxy. Call MCP tools through a governed pipeline with policy enforcement, DLP scanning, and full audit trail.

## Installation

```bash
# The SDK is not published to PyPI (deliberately — it versions with the
# gateway, not independently). Install from the repository:
pip install "git+https://github.com/vojtahampl/ai-governance-gateway.git#subdirectory=sdk"
```

## Quick Start

```python
from ai_governance_gateway import GatewayClient

with GatewayClient("https://gateway.example.com", api_key="gw-xxxx") as gw:
    result = gw.call_tool("server-id", "search_employees", {"query": "Jan"})
    print(result.result)              # tool output
    print(result.gateway.request_id)  # for audit trail
    print(result.gateway.latency_ms)  # proxy latency
```

## Async Usage

```python
from ai_governance_gateway import AsyncGatewayClient

async with AsyncGatewayClient("https://gateway.example.com", api_key="gw-xxxx") as gw:
    result = await gw.call_tool("finance-server-id", "query_revenue", {
        "quarter": "2026-Q2",
    })
    print(result.result)
```

## Error Handling

The SDK raises specific exceptions for each governance decision:

```python
from ai_governance_gateway import (
    GatewayClient,
    PolicyDeniedError,
    DLPBlockedError,
    ServerNotFoundError,
)

with GatewayClient(url, api_key=key) as gw:
    try:
        result = gw.call_tool("hr-server", "delete_employee", {"id": "EMP-001"})
    except PolicyDeniedError as e:
        # Tool call blocked by access policy
        print(f"Policy denied: {e.message} (request: {e.request_id})")
    except DLPBlockedError as e:
        # Sensitive data detected (PII, credentials, etc.)
        print(f"DLP blocked: {e.message}")
    except ServerNotFoundError:
        # MCP server not registered in gateway
        print("Server not found")
```

### Exception Hierarchy

| Exception | HTTP | Gateway Error Code |
|---|---|---|
| `AuthenticationError` | 401 | UNAUTHORIZED |
| `AuthorizationError` | 403 | FORBIDDEN |
| `PolicyDeniedError` | 403 | MCP_POLICY_DENIED |
| `DLPBlockedError` | 400 | MCP_DLP_BLOCKED |
| `SecurityBlockError` | 400 | MCP_SECURITY_BLOCK |
| `SSRFBlockedError` | 502 | MCP_SSRF_BLOCKED |
| `ServerNotFoundError` | 404 | MCP_SERVER_NOT_FOUND |
| `ServerTimeoutError` | 504 | MCP_SERVER_TIMEOUT |
| `ServerUnreachableError` | 502 | MCP_SERVER_UNREACHABLE |
| `ResultTooLargeError` | 413 | MCP_RESULT_TOO_LARGE |
| `InternalError` | 500 | INTERNAL_ERROR |

All exceptions inherit from `GatewayError` and expose `.message` and `.request_id`.

## Default Metadata

Attach metadata to every call (useful for tracing):

```python
gw = GatewayClient(
    "https://gateway.example.com",
    api_key="gw-xxxx",
    default_metadata={"agent_id": "support-bot", "environment": "production"},
)
# Every call_tool() will include this metadata automatically
```

## Response Object

```python
result = gw.call_tool("server-id", "tool_name", {"param": "value"})

result.result               # Any — the MCP tool's output
result.gateway.request_id   # str — unique request ID (for audit trail)
result.gateway.mcp_server   # str — server name
result.gateway.mcp_tool     # str — tool name
result.gateway.latency_ms   # int — gateway proxy latency
result.data_classification  # str | None — e.g. "confidential"
result.trust_level          # str | None — "internal" or "external"
```

## Development

```bash
cd sdk
pip install -e ".[dev]"
pytest tests/
```
