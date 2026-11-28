"""MCP Governance Proxy — core pipeline endpoint.

12-step governance pipeline for MCP tool calls:
Auth -> Policy -> DLP input -> Security -> SSRF check -> Forward ->
Size check -> Security output -> DLP output -> Audit -> Response

Invariants enforced: INV-01 through INV-08.
"""

import hashlib
import json
import logging
import os
import re
import time
import uuid
from typing import Annotated, Any
from urllib.parse import urlparse, urlunparse

import httpx
from fastapi import APIRouter, Depends, Header, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from app.audit.service import AuditContext, write_audit_record
from app.auth.service import authenticate, extract_bearer_token
from app.database import get_db
from app.exceptions import AuthenticationError, AuthorizationError, ContainmentError

logger = logging.getLogger(__name__)
router = APIRouter()


class _McpScanMessage(BaseModel):
    """Minimal message wrapper for reusing the security scanner on MCP payloads."""
    role: str = "user"
    content: str

# Timeout for MCP server calls
_MCP_TIMEOUT = httpx.Timeout(connect=5.0, read=30.0, write=5.0, pool=5.0)


class McpToolCallRequest(BaseModel):
    """Request body for MCP tool invocation."""
    params: dict[str, Any] = Field(default_factory=dict, description="Tool input parameters")
    metadata: dict[str, Any] | None = Field(default=None, description="Optional metadata")


@router.post("/mcp/{server_id}/tools/{tool_name}")
async def mcp_tool_call(
    request: Request,
    server_id: str,
    tool_name: str,
    body: McpToolCallRequest,
    authorization: Annotated[str | None, Header()] = None,
    db: AsyncSession = Depends(get_db),
):
    """MCP governance proxy — tool call with full governance pipeline."""
    start_time = time.monotonic()
    gateway_request_id = str(uuid.uuid4())

    # Hash params for audit (never log raw params — may contain PII)
    params_hash = hashlib.sha256(
        json.dumps(body.params, sort_keys=True, default=str).encode()
    ).hexdigest()[:16]

    audit_ctx = AuditContext(
        request_id=gateway_request_id,
        status="internal_error",
        http_status=500,
        latency_ms=0,
        mcp_server_id=server_id,
        mcp_tool_name=tool_name,
        mcp_params_hash=params_hash,
    )

    try:
        # === Step 1: Authenticate ===
        raw_key = extract_bearer_token(authorization)
        if not raw_key:
            raise AuthenticationError()
        client = await authenticate(raw_key, db)
        audit_ctx.client_id = str(client.id)
        audit_ctx.key_prefix = client.key_prefix

        # Containment (audit 2G1): `halted` must stop MCP tool calls too, before
        # any forwarding to the MCP server.
        from app.governance import containment as _containment

        await _containment.enforce(db, str(client.id))

        if client.is_admin:
            raise AuthorizationError("Admin API keys cannot be used for MCP tool calls")

        # === Step 2: Resolve MCP server (INV-05: must be registered) ===
        from app.mcp.registry import get_server

        server = await get_server(server_id, db)
        if server is None:
            audit_ctx.status = "mcp_server_not_found"
            audit_ctx.http_status = 404
            audit_ctx.mcp_result_status = "not_found"
            raise HTTPException(
                status_code=404,
                detail={"error": {"code": "MCP_SERVER_NOT_FOUND", "message": f"MCP server '{server_id}' not registered or disabled", "request_id": gateway_request_id}},
            )

        # === Step 3: Policy check (INV-01: deny-by-default) ===
        from app.mcp.policy import evaluate_mcp_access

        policy_decision = await evaluate_mcp_access(
            str(client.id), server_id, tool_name, db
        )
        if policy_decision == "deny":
            audit_ctx.status = "mcp_policy_denied"
            audit_ctx.http_status = 403
            audit_ctx.mcp_result_status = "policy_deny"
            audit_ctx.latency_ms = int((time.monotonic() - start_time) * 1000)
            await write_audit_record(audit_ctx, db)
            raise HTTPException(
                status_code=403,
                detail={"error": {"code": "MCP_POLICY_DENIED", "message": f"Access denied to {tool_name} on server {server.name}", "request_id": gateway_request_id}},
            )

        # === Step 4: DLP input scan (INV-03: JSON-aware) ===
        from app.dlp.detector import scan_json_recursive
        from app.dlp.policy import PROVIDER_CLOUD, PROVIDER_LOCAL, evaluate_async

        dlp_input_result = await scan_json_recursive(body.params, location="mcp_input", db=db)
        if not dlp_input_result.is_clean:
            provider_type = PROVIDER_LOCAL if server.trust_level == "internal" else PROVIDER_CLOUD
            dlp_decision = await evaluate_async([dlp_input_result], provider_type=provider_type, db=db)

            if dlp_decision.action == "BLOCK":
                audit_ctx.status = "mcp_dlp_block"
                audit_ctx.http_status = 400
                audit_ctx.mcp_result_status = "dlp_block"
                audit_ctx.latency_ms = int((time.monotonic() - start_time) * 1000)
                await write_audit_record(audit_ctx, db)

                # Record DLP hit events
                await _record_dlp_hits(dlp_input_result.findings, "input", server.trust_level, gateway_request_id, db)

                from app.alerting.service import fire_alert
                await fire_alert("dlp_block_any", {"direction": "mcp_input", "request_id": gateway_request_id})

                raise HTTPException(
                    status_code=400,
                    detail={"error": {"code": "MCP_DLP_BLOCKED", "message": "Tool call blocked by DLP policy", "request_id": gateway_request_id}},
                )

            if dlp_decision.action == "WARN":
                logger.warning(
                    "MCP DLP WARN: request_id=%s server=%s tool=%s categories=%s",
                    gateway_request_id, server.name, tool_name, dlp_input_result.categories,
                )
                await _record_dlp_hits(dlp_input_result.findings, "input", server.trust_level, gateway_request_id, db)

        # === Step 5: Security scan input ===
        # Basic injection pattern check on params (reuse existing scanner)
        from app.security.classifier import classify_messages
        from app.security.scanner import scan_content as scan_security

        param_text = json.dumps(body.params, default=str)
        # Wrap as a user message for the existing scanner interface
        sec_messages = [_McpScanMessage(content=param_text)]
        sec_classifications = classify_messages(sec_messages)
        sec_result = scan_security(sec_messages, sec_classifications)

        if sec_result.risk_level in ("high", "critical"):
            from app.security.policy import evaluate_policy
            sec_decision = evaluate_policy(sec_result)
            audit_ctx.security_risk_level = sec_result.risk_level
            audit_ctx.security_action = sec_decision.action

            if sec_decision.action == "block":
                audit_ctx.status = "mcp_security_block"
                audit_ctx.http_status = 400
                audit_ctx.mcp_result_status = "security_block"
                audit_ctx.latency_ms = int((time.monotonic() - start_time) * 1000)
                await write_audit_record(audit_ctx, db)
                raise HTTPException(
                    status_code=400,
                    detail={"error": {"code": "MCP_SECURITY_BLOCK", "message": "Tool call blocked by security policy", "request_id": gateway_request_id}},
                )

        # === Step 6: SSRF runtime check (INV-08: DNS rebinding protection) ===
        from app.security.ssrf import SSRFValidationError, validate_url_runtime

        try:
            validated_ip = await validate_url_runtime(server.url)
        except SSRFValidationError as e:
            audit_ctx.status = "mcp_ssrf_blocked"
            audit_ctx.http_status = 502
            audit_ctx.mcp_result_status = "ssrf_block"
            audit_ctx.latency_ms = int((time.monotonic() - start_time) * 1000)
            await write_audit_record(audit_ctx, db)
            logger.critical("SSRF blocked for MCP server %s: %s", server.name, e)
            raise HTTPException(
                status_code=502,
                detail={"error": {"code": "MCP_SSRF_BLOCKED", "message": "MCP server URL failed security validation", "request_id": gateway_request_id}},
            )

        # === Step 7: Forward to MCP server ===
        headers = {"Content-Type": "application/json"}
        if server.credential_env_key:
            # Defense in depth (audit G2): only forward a MCP_CRED_* process
            # variable, even if a row predates the admin-side validator — never
            # an arbitrary secret like AUDIT_HMAC_KEY or SECRET_KEY.
            if re.match(r"^MCP_CRED_[A-Z0-9_]+$", server.credential_env_key):
                credential = os.environ.get(server.credential_env_key, "")
                if credential:
                    headers["Authorization"] = f"Bearer {credential}"
            else:
                logger.error(
                    "mcp_credential_env_key_rejected: server=%s key=%s (not MCP_CRED_*)",
                    server.id, server.credential_env_key,
                )

        mcp_request_body = {
            "jsonrpc": "2.0",
            "method": "tools/call",
            "params": {
                "name": tool_name,
                "arguments": body.params,
            },
            "id": gateway_request_id,
        }

        # Pin the connection to the IP the SSRF check just validated, so a DNS
        # rebind between the check and the connect cannot redirect a plaintext
        # request to a private address (audit G9). TLS keeps the hostname — a
        # rebind there fails certificate validation, so pinning the IP would
        # only break SNI/cert checks.
        target_url = server.url
        request_headers = dict(headers)
        parsed_target = urlparse(server.url)
        if parsed_target.scheme == "http" and validated_ip:
            port = parsed_target.port or 80
            ip_host = f"[{validated_ip}]" if ":" in validated_ip else validated_ip
            target_url = urlunparse((
                "http", f"{ip_host}:{port}", parsed_target.path or "/",
                parsed_target.params, parsed_target.query, parsed_target.fragment,
            ))
            request_headers["Host"] = parsed_target.netloc
        try:
            async with httpx.AsyncClient(timeout=_MCP_TIMEOUT, follow_redirects=False) as mcp_client:
                mcp_response = await mcp_client.post(
                    target_url,
                    json=mcp_request_body,
                    headers=request_headers,
                )
        except httpx.TimeoutException:
            audit_ctx.status = "mcp_timeout"
            audit_ctx.http_status = 504
            audit_ctx.mcp_result_status = "timeout"
            audit_ctx.latency_ms = int((time.monotonic() - start_time) * 1000)
            await write_audit_record(audit_ctx, db)
            raise HTTPException(
                status_code=504,
                detail={"error": {"code": "MCP_SERVER_TIMEOUT", "message": f"MCP server '{server.name}' timed out", "request_id": gateway_request_id}},
            )
        except httpx.ConnectError:
            audit_ctx.status = "mcp_unreachable"
            audit_ctx.http_status = 502
            audit_ctx.mcp_result_status = "unreachable"
            audit_ctx.latency_ms = int((time.monotonic() - start_time) * 1000)
            await write_audit_record(audit_ctx, db)
            raise HTTPException(
                status_code=502,
                detail={"error": {"code": "MCP_SERVER_UNREACHABLE", "message": f"MCP server '{server.name}' is unreachable", "request_id": gateway_request_id}},
            )

        # === Step 8: Response size check ===
        response_bytes = len(mcp_response.content)
        if response_bytes > server.max_result_size_bytes:
            audit_ctx.status = "mcp_result_too_large"
            audit_ctx.http_status = 413
            audit_ctx.mcp_result_status = "too_large"
            audit_ctx.latency_ms = int((time.monotonic() - start_time) * 1000)
            await write_audit_record(audit_ctx, db)
            raise HTTPException(
                status_code=413,
                detail={"error": {"code": "MCP_RESULT_TOO_LARGE", "message": f"Tool result exceeds size limit ({response_bytes} > {server.max_result_size_bytes})", "request_id": gateway_request_id}},
            )

        try:
            mcp_result = mcp_response.json()
        except Exception:
            mcp_result = {"raw": mcp_response.text[:10000]}

        tool_result = mcp_result.get("result", mcp_result)

        # === Step 9: Security scan output (INV-06: tool results are untrusted) ===
        if isinstance(tool_result, dict):
            result_text = json.dumps(tool_result, default=str)
        else:
            result_text = str(tool_result)

        sec_output_messages = [_McpScanMessage(content=result_text)]
        sec_output_classifications = classify_messages(sec_output_messages)
        sec_output_result = scan_security(sec_output_messages, sec_output_classifications)
        audit_ctx.security_risk_level = sec_output_result.risk_level

        # The tool OUTPUT is the indirect-prompt-injection channel, so the same
        # policy that gates the INPUT must gate it (audit 2G4): previously the
        # output verdict was only audited, and a "critical injection" result was
        # still returned to the client with 200.
        if sec_output_result.risk_level in ("high", "critical"):
            from app.security.policy import evaluate_policy

            sec_out_decision = evaluate_policy(sec_output_result)
            audit_ctx.security_action = sec_out_decision.action
            if sec_out_decision.action == "block":
                audit_ctx.status = "mcp_security_block_output"
                audit_ctx.http_status = 400
                audit_ctx.mcp_result_status = "security_block_output"
                audit_ctx.latency_ms = int((time.monotonic() - start_time) * 1000)
                await write_audit_record(audit_ctx, db)
                raise HTTPException(
                    status_code=400,
                    detail={"error": {"code": "MCP_SECURITY_BLOCK_OUTPUT", "message": "Tool result blocked: prompt injection detected in the output (INV-06)", "request_id": gateway_request_id}},
                )

        # === Step 10: DLP output scan (INV-03) ===
        if isinstance(tool_result, (dict, list)):
            dlp_output_result = await scan_json_recursive(tool_result, location="mcp_output", db=db)
        else:
            from app.dlp.detector import scan_text_async
            dlp_output_result = await scan_text_async(str(tool_result), location="mcp_output", db=db)

        if not dlp_output_result.is_clean:
            provider_type = PROVIDER_LOCAL if server.trust_level == "internal" else PROVIDER_CLOUD
            dlp_out_decision = await evaluate_async([dlp_output_result], provider_type=provider_type, db=db)
            await _record_dlp_hits(dlp_output_result.findings, "output", server.trust_level, gateway_request_id, db)

            if dlp_out_decision.action == "BLOCK":
                audit_ctx.status = "mcp_dlp_block_output"
                audit_ctx.http_status = 400
                audit_ctx.mcp_result_status = "dlp_block_output"
                audit_ctx.latency_ms = int((time.monotonic() - start_time) * 1000)
                await write_audit_record(audit_ctx, db)
                raise HTTPException(
                    status_code=400,
                    detail={"error": {"code": "MCP_DLP_BLOCKED", "message": "Tool result blocked by DLP policy (output scan)", "request_id": gateway_request_id}},
                )

        # === Step 11: Audit write (INV-02: tamper-evident) ===
        audit_ctx.status = "success"
        audit_ctx.http_status = 200
        audit_ctx.mcp_result_status = "success"
        audit_ctx.latency_ms = int((time.monotonic() - start_time) * 1000)
        audit_ctx.provider_used = f"mcp:{server.name}"
        await write_audit_record(audit_ctx, db)

        # === Step 12: Return to client ===
        response_body = {
            "result": tool_result,
            "gateway": {
                "request_id": gateway_request_id,
                "mcp_server": server.name,
                "mcp_tool": tool_name,
                "latency_ms": audit_ctx.latency_ms,
            },
        }

        response = JSONResponse(content=response_body)

        # Transparency headers (FR-09: AI Act Art. 13)
        response.headers["X-MCP-Server"] = server.name
        response.headers["X-MCP-Tool"] = tool_name
        response.headers["X-MCP-Data-Classification"] = server.data_classification
        response.headers["X-MCP-Trust-Level"] = server.trust_level
        response.headers["X-Gateway-Request-ID"] = gateway_request_id

        return response

    except HTTPException:
        raise
    except ContainmentError:
        # Containment halts the MCP path too (audit 2G1); audit it and let the
        # global ContainmentError handler shape the 503 service_contained.
        audit_ctx.status = "mcp_service_contained"
        audit_ctx.http_status = 503
        audit_ctx.latency_ms = int((time.monotonic() - start_time) * 1000)
        try:
            await write_audit_record(audit_ctx, db)
        except Exception:
            logger.critical("Failed to write MCP containment audit record")
        raise
    except AuthenticationError:
        audit_ctx.status = "auth_error"
        audit_ctx.http_status = 401
        audit_ctx.latency_ms = int((time.monotonic() - start_time) * 1000)
        await write_audit_record(audit_ctx, db)
        raise HTTPException(status_code=401, detail={"error": {"code": "UNAUTHORIZED", "message": "Invalid API key"}})
    except AuthorizationError as e:
        audit_ctx.status = "authz_error"
        audit_ctx.http_status = 403
        audit_ctx.latency_ms = int((time.monotonic() - start_time) * 1000)
        await write_audit_record(audit_ctx, db)
        raise HTTPException(status_code=403, detail={"error": {"code": "FORBIDDEN", "message": str(e)}})
    except Exception as e:
        logger.exception("Unhandled error in MCP proxy: %s", e)
        audit_ctx.latency_ms = int((time.monotonic() - start_time) * 1000)
        audit_ctx.mcp_result_status = "error"
        try:
            await write_audit_record(audit_ctx, db)
        except Exception:
            logger.critical("Failed to write MCP error audit record")
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": "INTERNAL_ERROR", "message": "MCP proxy internal error", "request_id": gateway_request_id}},
        )


async def _record_dlp_hits(
    findings: list, direction: str, trust_level: str, request_id: str, db: AsyncSession
) -> None:
    """Record DLP hit events for MCP tool calls (async, fire-and-forget)."""
    try:
        from app.admin_config.models import DlpHitEvent
        for f in findings:
            db.add(DlpHitEvent(
                rule_name=f.pattern_name,
                category=f.category,
                severity=f.severity,
                direction=direction,
                provider_type=f"mcp_{trust_level}",
                request_id=request_id,
            ))
        await db.commit()
    except Exception as e:
        logger.warning("Failed to record MCP DLP hit events: %s", e)
        await db.rollback()
