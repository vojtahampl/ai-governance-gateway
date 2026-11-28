"""MCP governance admin endpoints — server registry CRUD, tool policies, stats."""

import logging
import re
import uuid

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.admin_config.config_store import get_config_store
from app.admin_config.models import ConfigChangeLog
from app.auth.sso import SSOUser, require_role
from app.database import get_db
from app.mcp.models import McpServer, McpToolPolicy
from app.mcp.registry import (
    delete_server,
    get_all_servers,
    register_server,
    update_server,
)
from app.posture.events import bump_posture_chain_epoch
from app.security.ssrf import SSRFValidationError

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/v1/admin/mcp", tags=["admin-mcp"])

# An MCP server may only borrow a process env var whose name is explicitly
# namespaced for MCP credentials. Without this, an admin could point
# `credential_env_key` at AUDIT_HMAC_KEY, SECRET_KEY, a provider key or
# DATABASE_URL and have the proxy forward that secret to an attacker-chosen
# URL as a Bearer token (audit G2). The operator provisions MCP creds as
# e.g. MCP_CRED_SERVICENOW=...; nothing else is selectable.
_MCP_CRED_ENV_RE = re.compile(r"^MCP_CRED_[A-Z0-9_]+$")


def _validate_credential_env_key(value: str | None) -> str | None:
    if value is not None and not _MCP_CRED_ENV_RE.match(value):
        raise ValueError(
            "credential_env_key must match ^MCP_CRED_[A-Z0-9_]+$ "
            "(only MCP_CRED_* process variables may be forwarded)"
        )
    return value


# --- Request/Response Models ---

class RegisterServerRequest(BaseModel):
    name: str = Field(..., max_length=100)
    url: str = Field(..., max_length=500)
    transport: str = Field(default="http_sse", max_length=20)
    trust_level: str = Field(default="external", max_length=20)
    data_classification: str = Field(default="confidential", max_length=50)
    owner: str = Field(..., max_length=255)
    credential_env_key: str | None = Field(default=None, max_length=100)
    max_result_size_bytes: int = Field(default=10_485_760, ge=1024, le=104_857_600)
    reason: str | None = Field(default=None, max_length=500)

    _ck = field_validator("credential_env_key")(_validate_credential_env_key)


class UpdateServerRequest(BaseModel):
    name: str | None = Field(default=None, max_length=100)
    url: str | None = Field(default=None, max_length=500)
    transport: str | None = Field(default=None, max_length=20)
    trust_level: str | None = Field(default=None, max_length=20)
    data_classification: str | None = Field(default=None, max_length=50)
    owner: str | None = Field(default=None, max_length=255)
    credential_env_key: str | None = Field(default=None, max_length=100)
    max_result_size_bytes: int | None = Field(default=None, ge=1024, le=104_857_600)
    enabled: bool | None = None

    _ck = field_validator("credential_env_key")(_validate_credential_env_key)
    reason: str | None = Field(default=None, max_length=500)


class CreatePolicyRequest(BaseModel):
    client_id: str
    server_id: str
    tool_name: str | None = Field(default=None, max_length=200)
    action: str = Field(..., pattern="^(allow|deny)$")
    reason: str | None = Field(default=None, max_length=500)


class UpdatePolicyRequest(BaseModel):
    action: str = Field(..., pattern="^(allow|deny)$")
    reason: str | None = Field(default=None, max_length=500)


# --- Helpers ---

def _server_to_dict(s: McpServer) -> dict:
    return {
        "id": str(s.id),
        "name": s.name,
        "url": s.url,
        "transport": s.transport,
        "trust_level": s.trust_level,
        "data_classification": s.data_classification,
        "owner": s.owner,
        "capabilities": s.capabilities,
        "tool_schemas_hash": s.tool_schemas_hash,
        "max_result_size_bytes": s.max_result_size_bytes,
        "enabled": s.enabled,
        "credential_env_key": s.credential_env_key,
        "created_at": s.created_at.isoformat() if s.created_at else None,
        "updated_at": s.updated_at.isoformat() if s.updated_at else None,
    }


def _policy_to_dict(p: McpToolPolicy) -> dict:
    return {
        "id": str(p.id),
        "client_id": str(p.client_id),
        "server_id": str(p.server_id),
        "tool_name": p.tool_name,
        "action": p.action,
        "created_at": p.created_at.isoformat() if p.created_at else None,
    }


# --- Server Registry CRUD ---

@router.get("/servers")
async def list_servers(
    operator: SSOUser = Depends(require_role("gateway_admin", "config_viewer")),
    db: AsyncSession = Depends(get_db),
):
    servers = await get_all_servers(db)
    return {"servers": [_server_to_dict(s) for s in servers]}


@router.post("/servers", status_code=201)
async def create_server(
    body: RegisterServerRequest,
    operator: SSOUser = Depends(require_role("gateway_admin")),
    db: AsyncSession = Depends(get_db),
):
    try:
        server = await register_server(
            name=body.name,
            url=body.url,
            transport=body.transport,
            trust_level=body.trust_level,
            data_classification=body.data_classification,
            owner=body.owner,
            credential_env_key=body.credential_env_key,
            max_result_size_bytes=body.max_result_size_bytes,
            db=db,
        )
    except SSRFValidationError as e:
        raise HTTPException(status_code=422, detail=f"SSRF validation failed: {e}")
    except ValueError as e:
        raise HTTPException(status_code=422, detail=str(e))
    except Exception as e:
        if "unique" in str(e).lower():
            raise HTTPException(status_code=409, detail=f"Server name '{body.name}' already exists")
        raise

    db.add(ConfigChangeLog(
        entity_type="mcp_server",
        entity_id=server.id,
        action="create",
        admin_user_id=operator.email,
        changes={"name": body.name, "url": body.url, "trust_level": body.trust_level,
                 "credential_env_key": body.credential_env_key},
        reason=body.reason,
    ))
    await db.commit()

    return {"server": _server_to_dict(server)}


@router.get("/servers/{server_id}")
async def get_server_detail(
    server_id: str,
    operator: SSOUser = Depends(require_role("gateway_admin", "config_viewer")),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(
        select(McpServer).where(McpServer.id == uuid.UUID(server_id))
    )
    server = result.scalar_one_or_none()
    if server is None:
        raise HTTPException(status_code=404, detail=f"MCP server '{server_id}' not found")
    return {"server": _server_to_dict(server)}


@router.put("/servers/{server_id}")
async def update_server_endpoint(
    server_id: str,
    body: UpdateServerRequest,
    operator: SSOUser = Depends(require_role("gateway_admin")),
    db: AsyncSession = Depends(get_db),
):
    updates = {k: v for k, v in body.model_dump(exclude={"reason"}).items() if v is not None}
    if not updates:
        raise HTTPException(status_code=422, detail="No fields to update")

    try:
        server = await update_server(server_id, updates, db)
    except SSRFValidationError as e:
        raise HTTPException(status_code=422, detail=f"SSRF validation failed: {e}")
    except ValueError as e:
        raise HTTPException(status_code=404 if "not found" in str(e).lower() else 422, detail=str(e))

    db.add(ConfigChangeLog(
        entity_type="mcp_server",
        entity_id=uuid.UUID(server_id),
        action="update",
        admin_user_id=operator.email,
        changes=updates,
        reason=body.reason,
    ))
    await db.commit()
    get_config_store().invalidate("mcp_servers")

    # Renaming a server changes the `tool_id` of its HISTORICAL posture events
    # (events derive tool_id from the current name), which rewrites every later
    # record hash. Bump the chain epoch so consumers re-anchor instead of
    # reading it as tail truncation (audit X1).
    if "name" in updates:
        await bump_posture_chain_epoch(db, reason=f"mcp server {server_id} renamed")

    return {"server": _server_to_dict(server)}


@router.delete("/servers/{server_id}")
async def delete_server_endpoint(
    server_id: str,
    operator: SSOUser = Depends(require_role("gateway_admin")),
    db: AsyncSession = Depends(get_db),
):
    deleted = await delete_server(server_id, db)
    if not deleted:
        raise HTTPException(status_code=404, detail=f"MCP server '{server_id}' not found")

    db.add(ConfigChangeLog(
        entity_type="mcp_server",
        entity_id=uuid.UUID(server_id),
        action="delete",
        admin_user_id=operator.email,
        changes={},
    ))
    await db.commit()

    # Deletion drops the server name, so its historical events' tool_id falls
    # back to the id string → chain rewrite. Bump the epoch (audit X1).
    await bump_posture_chain_epoch(db, reason=f"mcp server {server_id} deleted")

    return {"ok": True}


# --- Tool Access Policies CRUD ---

@router.get("/policies")
async def list_policies(
    operator: SSOUser = Depends(require_role("gateway_admin", "config_viewer")),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(select(McpToolPolicy).order_by(McpToolPolicy.server_id, McpToolPolicy.tool_name))
    policies = result.scalars().all()
    return {"policies": [_policy_to_dict(p) for p in policies]}


@router.post("/policies", status_code=201)
async def create_policy(
    body: CreatePolicyRequest,
    operator: SSOUser = Depends(require_role("gateway_admin")),
    db: AsyncSession = Depends(get_db),
):
    policy = McpToolPolicy(
        id=uuid.uuid4(),
        client_id=uuid.UUID(body.client_id),
        server_id=uuid.UUID(body.server_id),
        tool_name=body.tool_name,
        action=body.action,
    )
    try:
        db.add(policy)
        await db.commit()
        await db.refresh(policy)
    except Exception as e:
        await db.rollback()
        if "unique" in str(e).lower():
            raise HTTPException(status_code=409, detail="Policy already exists for this client/server/tool combination")
        raise

    get_config_store().invalidate("mcp_tool_policies")

    db.add(ConfigChangeLog(
        entity_type="mcp_tool_policy",
        entity_id=policy.id,
        action="create",
        admin_user_id=operator.email,
        changes={"client_id": body.client_id, "server_id": body.server_id, "tool_name": body.tool_name, "action": body.action},
        reason=body.reason,
    ))
    await db.commit()

    return {"policy": _policy_to_dict(policy)}


@router.put("/policies/{policy_id}")
async def update_policy(
    policy_id: str,
    body: UpdatePolicyRequest,
    operator: SSOUser = Depends(require_role("gateway_admin")),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(
        select(McpToolPolicy).where(McpToolPolicy.id == uuid.UUID(policy_id))
    )
    policy = result.scalar_one_or_none()
    if policy is None:
        raise HTTPException(status_code=404, detail="Policy not found")

    old_action = policy.action
    policy.action = body.action
    await db.commit()
    await db.refresh(policy)
    get_config_store().invalidate("mcp_tool_policies")

    db.add(ConfigChangeLog(
        entity_type="mcp_tool_policy",
        entity_id=uuid.UUID(policy_id),
        action="update",
        admin_user_id=operator.email,
        changes={"action": {"old": old_action, "new": body.action}},
        reason=body.reason,
    ))
    await db.commit()

    return {"policy": _policy_to_dict(policy)}


@router.delete("/policies/{policy_id}")
async def delete_policy(
    policy_id: str,
    operator: SSOUser = Depends(require_role("gateway_admin")),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(
        select(McpToolPolicy).where(McpToolPolicy.id == uuid.UUID(policy_id))
    )
    policy = result.scalar_one_or_none()
    if policy is None:
        raise HTTPException(status_code=404, detail="Policy not found")

    await db.delete(policy)
    await db.commit()
    get_config_store().invalidate("mcp_tool_policies")

    return {"ok": True}


# --- Dashboard Stats ---

@router.get("/stats")
async def mcp_stats(
    days: int = 7,
    operator: SSOUser = Depends(require_role("gateway_admin", "config_viewer")),
    db: AsyncSession = Depends(get_db),
):
    """Aggregated MCP usage stats for the dashboard."""
    from datetime import datetime, timedelta, timezone

    from app.audit.models import AuditRecord

    since = datetime.now(timezone.utc) - timedelta(days=days)

    # Total MCP calls
    total_q = await db.execute(
        select(func.count(AuditRecord.id)).where(
            AuditRecord.mcp_server_id.is_not(None),
            AuditRecord.timestamp >= since,
        )
    )
    total_calls = total_q.scalar_one()

    # Blocked calls
    blocked_q = await db.execute(
        select(func.count(AuditRecord.id)).where(
            AuditRecord.mcp_server_id.is_not(None),
            AuditRecord.timestamp >= since,
            AuditRecord.status.like("mcp_%block%"),
        )
    )
    blocked = blocked_q.scalar_one()

    # Average latency
    avg_q = await db.execute(
        select(func.avg(AuditRecord.latency_ms)).where(
            AuditRecord.mcp_server_id.is_not(None),
            AuditRecord.timestamp >= since,
            AuditRecord.status == "success",
        )
    )
    avg_latency = avg_q.scalar_one()

    # DLP hits (from dlp_hit_events)
    from app.admin_config.models import DlpHitEvent

    dlp_q = await db.execute(
        select(func.count(DlpHitEvent.id)).where(
            DlpHitEvent.provider_type.like("mcp_%"),
            DlpHitEvent.created_at >= since,
        )
    )
    dlp_hits = dlp_q.scalar_one()

    # By server
    by_server_q = await db.execute(
        select(
            AuditRecord.mcp_server_id,
            func.count(AuditRecord.id).label("call_count"),
        )
        .where(
            AuditRecord.mcp_server_id.is_not(None),
            AuditRecord.timestamp >= since,
        )
        .group_by(AuditRecord.mcp_server_id)
        .order_by(func.count(AuditRecord.id).desc())
        .limit(10)
    )
    by_server = [{"server_id": row[0], "call_count": row[1]} for row in by_server_q.all()]

    # Top blocked tools
    top_blocked_q = await db.execute(
        select(
            AuditRecord.mcp_tool_name,
            func.count(AuditRecord.id).label("count"),
        )
        .where(
            AuditRecord.mcp_server_id.is_not(None),
            AuditRecord.timestamp >= since,
            AuditRecord.status.like("mcp_%block%"),
        )
        .group_by(AuditRecord.mcp_tool_name)
        .order_by(func.count(AuditRecord.id).desc())
        .limit(10)
    )
    top_blocked = [{"tool": row[0], "count": row[1]} for row in top_blocked_q.all()]

    return {
        "summary": {
            "total_calls": total_calls,
            "blocked": blocked,
            "dlp_hits": dlp_hits,
            "avg_latency_ms": round(avg_latency, 1) if avg_latency else 0,
        },
        "by_server": by_server,
        "top_blocked": top_blocked,
    }
