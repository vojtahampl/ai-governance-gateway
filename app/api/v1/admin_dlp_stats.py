"""DLP rule hit statistics endpoint."""

import logging
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.admin_config.models import DlpHitEvent
from app.auth.sso import SSOUser, require_role
from app.database import get_db

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/v1/admin/dlp", tags=["admin-dlp-stats"])


@router.get("/stats")
async def get_dlp_stats(
    days: int = Query(default=7, ge=1, le=90),
    operator: SSOUser = Depends(require_role("gateway_admin", "dlp_admin", "config_viewer")),
    db: AsyncSession = Depends(get_db),
):
    since = datetime.now(timezone.utc) - timedelta(days=days)

    # Per-rule hit counts
    result = await db.execute(
        select(
            DlpHitEvent.rule_name,
            DlpHitEvent.category,
            DlpHitEvent.severity,
            func.count().label("hit_count"),
            func.max(DlpHitEvent.created_at).label("last_hit"),
        )
        .where(DlpHitEvent.created_at >= since)
        .group_by(DlpHitEvent.rule_name, DlpHitEvent.category, DlpHitEvent.severity)
        .order_by(func.count().desc())
    )
    rows = result.all()

    stats = [
        {
            "rule_name": r.rule_name,
            "category": r.category,
            "severity": r.severity,
            "hit_count": r.hit_count,
            "last_hit": r.last_hit.isoformat() if r.last_hit else None,
        }
        for r in rows
    ]

    # Total hits
    total_result = await db.execute(
        select(func.count()).select_from(DlpHitEvent).where(DlpHitEvent.created_at >= since)
    )
    total = total_result.scalar() or 0

    return {
        "stats": stats,
        "total_hits": total,
        "period_days": days,
    }
