"""Admin API for agent registrations (ADR-0004: `client_id x agent_urn`).

Registration is what promotes an `X-Agent-Id` declaration from *declared*
to **attested** and puts the URN into the signed `/posture/agents` feed.
Until now the only path was `docker exec` with `scripts/register_agent.py`
(POZ-05 finding): no RBAC, no config-change audit, and a lifecycle nobody
could delegate. This router is the same operation as a governed admin
action — `gateway_admin` only, every mutation lands in `config_change_log`.

The CLI script stays for break-glass use; this is the paved road.
"""

import logging
import uuid
from typing import cast

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import text
from sqlalchemy.engine import CursorResult
from sqlalchemy.ext.asyncio import AsyncSession

from app.admin_config.models import ConfigChangeLog
from app.auth.sso import SSOUser, require_role
from app.database import get_db
from app.posture.agent_identity import AGENT_URN_PATTERN

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/v1/admin/agent-registrations", tags=["admin-agent-registrations"])

#: config_change_log requires an entity_id; registrations are keyed by pair,
#: so changes log under one sentinel entity with the pair in `changes`.
_SENTINEL_ENTITY_ID = uuid.UUID("00000000-0000-0000-0000-000000000004")


class RegistrationCreate(BaseModel):
    client_key_prefix: str = Field(..., min_length=3, max_length=64)
    agent_urn: str = Field(..., min_length=1, max_length=512)
    note: str | None = Field(default=None, max_length=500)


class RegistrationDelete(BaseModel):
    client_key_prefix: str = Field(..., min_length=3, max_length=64)
    agent_urn: str = Field(..., min_length=1, max_length=512)


async def _client_by_prefix(db: AsyncSession, prefix: str):
    row = (
        await db.execute(
            text("SELECT id, name FROM clients WHERE key_prefix = :p"), {"p": prefix}
        )
    ).first()
    if row is None:
        raise HTTPException(
            status_code=404,
            detail={"error": {"code": "client_not_found",
                              "message": f"no client with key prefix {prefix!r}"}},
        )
    return row


def _validate_urn(urn: str) -> None:
    if not AGENT_URN_PATTERN.match(urn):
        raise HTTPException(
            status_code=422,
            detail={"error": {"code": "invalid_agent_urn",
                              "message": "URN must match agentspm:agent:<namespace>:<name>"}},
        )


@router.get("")
async def list_registrations(
    operator: SSOUser = Depends(require_role("gateway_admin", "config_viewer")),
    db: AsyncSession = Depends(get_db),
):
    rows = (
        await db.execute(text(
            "SELECT c.name, c.key_prefix, r.agent_urn, r.registered_by, r.note, r.created_at "
            "FROM agent_registrations r JOIN clients c ON c.id = r.client_id "
            "ORDER BY c.name, r.agent_urn"
        ))
    ).all()
    return {
        "registrations": [
            {
                "client_name": name,
                "client_key_prefix": prefix,
                "agent_urn": urn,
                "registered_by": by,
                "note": note,
                "created_at": created.isoformat() if created else None,
            }
            for name, prefix, urn, by, note, created in rows
        ]
    }


@router.post("", status_code=201)
async def create_registration(
    body: RegistrationCreate,
    operator: SSOUser = Depends(require_role("gateway_admin")),
    db: AsyncSession = Depends(get_db),
):
    _validate_urn(body.agent_urn)
    client = await _client_by_prefix(db, body.client_key_prefix)

    result = cast("CursorResult", await db.execute(
        text(
            "INSERT INTO agent_registrations (id, client_id, agent_urn, registered_by, note) "
            "VALUES (:id, :cid, :urn, :by, :note) "
            "ON CONFLICT (client_id, agent_urn) DO NOTHING"
        ),
        {
            "id": str(uuid.uuid4()),
            "cid": str(client[0]),
            "urn": body.agent_urn,
            "by": operator.email,
            "note": body.note,
        },
    ))
    created = bool(result.rowcount)
    if created:
        db.add(ConfigChangeLog(
            entity_type="agent_registration",
            entity_id=_SENTINEL_ENTITY_ID,
            action="create",
            admin_user_id=operator.email,
            changes={
                "client_key_prefix": body.client_key_prefix,
                "agent_urn": body.agent_urn,
                "note": body.note,
            },
        ))
    await db.commit()
    logger.info(
        "agent registration %s: %s x %s by %s",
        "created" if created else "already-exists",
        body.client_key_prefix, body.agent_urn, operator.email,
    )
    return {
        "created": created,
        "client_name": client[1],
        "agent_urn": body.agent_urn,
        "attested": True,
    }


@router.delete("")
async def delete_registration(
    body: RegistrationDelete,
    operator: SSOUser = Depends(require_role("gateway_admin")),
    db: AsyncSession = Depends(get_db),
):
    _validate_urn(body.agent_urn)
    client = await _client_by_prefix(db, body.client_key_prefix)
    result = cast("CursorResult", await db.execute(
        text(
            "DELETE FROM agent_registrations "
            "WHERE client_id = :cid AND agent_urn = :urn"
        ),
        {"cid": str(client[0]), "urn": body.agent_urn},
    ))
    removed = result.rowcount
    if removed:
        db.add(ConfigChangeLog(
            entity_type="agent_registration",
            entity_id=_SENTINEL_ENTITY_ID,
            action="delete",
            admin_user_id=operator.email,
            changes={
                "client_key_prefix": body.client_key_prefix,
                "agent_urn": body.agent_urn,
            },
        ))
    await db.commit()
    logger.info(
        "agent registration removed=%s: %s x %s by %s",
        removed, body.client_key_prefix, body.agent_urn, operator.email,
    )
    return {"removed": removed}
