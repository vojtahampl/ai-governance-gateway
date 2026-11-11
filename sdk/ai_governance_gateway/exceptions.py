"""Exception hierarchy for AI Governance Gateway SDK.

Each gateway error code maps to a specific exception class.
All exceptions inherit from GatewayError.
"""

from __future__ import annotations


class GatewayError(Exception):
    """Base exception for all gateway errors."""

    def __init__(self, message: str, request_id: str | None = None) -> None:
        self.message = message
        self.request_id = request_id
        super().__init__(message)

    def __repr__(self) -> str:
        return f"{type(self).__name__}(message={self.message!r}, request_id={self.request_id!r})"


# --- Authentication / Authorization ---

class AuthenticationError(GatewayError):
    """Invalid or missing API key (401)."""


class AuthorizationError(GatewayError):
    """Forbidden — e.g. admin key used for MCP calls (403)."""


# --- MCP Governance ---

class PolicyDeniedError(GatewayError):
    """Tool call denied by MCP access policy (403)."""


class DLPBlockedError(GatewayError):
    """Tool call blocked by DLP scan — sensitive data detected (400)."""


class SecurityBlockError(GatewayError):
    """Tool call blocked by security scanner — injection risk (400)."""


class SSRFBlockedError(GatewayError):
    """MCP server URL failed SSRF validation (502)."""


# --- MCP Server Errors ---

class ServerNotFoundError(GatewayError):
    """MCP server not registered or disabled (404)."""


class ServerTimeoutError(GatewayError):
    """MCP server did not respond in time (504)."""


class ServerUnreachableError(GatewayError):
    """MCP server is unreachable (502)."""


class ResultTooLargeError(GatewayError):
    """MCP server response exceeds size limit (413)."""


# --- Internal ---

class InternalError(GatewayError):
    """Unexpected gateway error (500)."""


# --- Error code dispatch ---

ERROR_CODE_MAP: dict[str, type[GatewayError]] = {
    "UNAUTHORIZED": AuthenticationError,
    "FORBIDDEN": AuthorizationError,
    "MCP_POLICY_DENIED": PolicyDeniedError,
    "MCP_DLP_BLOCKED": DLPBlockedError,
    "MCP_SECURITY_BLOCK": SecurityBlockError,
    "MCP_SSRF_BLOCKED": SSRFBlockedError,
    "MCP_SERVER_NOT_FOUND": ServerNotFoundError,
    "MCP_SERVER_TIMEOUT": ServerTimeoutError,
    "MCP_SERVER_UNREACHABLE": ServerUnreachableError,
    "MCP_RESULT_TOO_LARGE": ResultTooLargeError,
    "INTERNAL_ERROR": InternalError,
}
