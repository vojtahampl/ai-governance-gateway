"""Config change audit trail endpoint — keyset pagination over ConfigChangeLog."""

import base64
import json
import logging
import uuid
from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import and_, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.admin_config.models import ConfigChangeLog
from app.auth.sso import SSOUser, require_role
from app.database import get_db

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/v1/admin/audit", tags=["admin-audit"])


def _encode_cursor(created_at: datetime, record_id: uuid.UUID) -> str:
    return base64.urlsafe_b64encode(
        json.dumps({"ts": created_at.isoformat(), "id": str(record_id)}).encode()
    ).decode()


def _decode_cursor(cursor: str) -> tuple[datetime, uuid.UUID]:
    try:
        data = json.loads(base64.urlsafe_b64decode(cursor))
        return datetime.fromisoformat(data["ts"]), uuid.UUID(data["id"])
    except (json.JSONDecodeError, KeyError, ValueError) as e:
        raise HTTPException(
            status_code=422,
            detail={"error": {"code": "invalid_cursor", "message": f"Invalid pagination cursor: {e}"}},
        )


def _change_to_dict(record: ConfigChangeLog) -> dict:
    return {
        "id": str(record.id),
        "entity_type": record.entity_type,
        "entity_id": str(record.entity_id),
        "action": record.action,
        "admin_user_id": record.admin_user_id,
        "changes": record.changes,
        "reason": record.reason,
        "created_at": record.created_at.isoformat(),
    }


@router.get("/config-changes")
async def list_config_changes(
    entity_type: str | None = Query(default=None),
    entity_id: uuid.UUID | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    cursor: str | None = Query(default=None),
    operator: SSOUser = Depends(require_role("gateway_admin", "dlp_admin", "rate_limit_admin", "config_viewer")),
    db: AsyncSession = Depends(get_db),
):
    stmt = select(ConfigChangeLog).order_by(
        ConfigChangeLog.created_at.desc(), ConfigChangeLog.id.desc()
    )

    if entity_type:
        stmt = stmt.where(ConfigChangeLog.entity_type == entity_type)
    if entity_id:
        stmt = stmt.where(ConfigChangeLog.entity_id == entity_id)

    if cursor:
        cursor_ts, cursor_id = _decode_cursor(cursor)
        stmt = stmt.where(
            and_(
                ConfigChangeLog.created_at <= cursor_ts,
                ~and_(
                    ConfigChangeLog.created_at == cursor_ts,
                    ConfigChangeLog.id >= cursor_id,
                ),
            )
        )

    # Fetch one extra to detect if there's a next page
    stmt = stmt.limit(limit + 1)

    result = await db.execute(stmt)
    rows = list(result.scalars().all())

    has_next = len(rows) > limit
    if has_next:
        rows = rows[:limit]

    next_cursor = None
    if has_next and rows:
        last = rows[-1]
        next_cursor = _encode_cursor(last.created_at, last.id)

    # Total count (unfiltered for this query)
    count_stmt = select(func.count()).select_from(ConfigChangeLog)
    if entity_type:
        count_stmt = count_stmt.where(ConfigChangeLog.entity_type == entity_type)
    if entity_id:
        count_stmt = count_stmt.where(ConfigChangeLog.entity_id == entity_id)
    total = (await db.execute(count_stmt)).scalar()

    return {
        "changes": [_change_to_dict(r) for r in rows],
        "total": total,
        "next_cursor": next_cursor,
    }
