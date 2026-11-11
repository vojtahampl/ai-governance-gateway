"""Config status endpoint — shows source (db/env) and count per config module."""

import logging

from fastapi import APIRouter, Depends
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.admin_config.models import DlpPolicyOverride, DlpRule, RateLimitTierConfig
from app.auth.sso import SSOUser, require_role
from app.database import get_db

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/v1/admin/config", tags=["admin-config"])


@router.get("/status")
async def get_config_status(
    operator: SSOUser = Depends(require_role("gateway_admin", "dlp_admin", "rate_limit_admin", "config_viewer")),
    db: AsyncSession = Depends(get_db),
):
    # DLP rules
    dlp_result = await db.execute(
        select(func.count(), func.max(DlpRule.updated_at)).select_from(DlpRule)
    )
    dlp_count, dlp_last = dlp_result.one()

    # DLP policy overrides
    policy_result = await db.execute(
        select(func.count(), func.max(DlpPolicyOverride.updated_at)).select_from(DlpPolicyOverride)
    )
    policy_count, policy_last = policy_result.one()

    # Rate limit tiers
    rl_result = await db.execute(
        select(func.count(), func.max(RateLimitTierConfig.updated_at)).select_from(RateLimitTierConfig)
    )
    rl_count, rl_last = rl_result.one()

    return {
        "modules": {
            "dlp_rules": {
                "source": "db" if dlp_count > 0 else "env",
                "count": dlp_count,
                "last_updated": dlp_last.isoformat() if dlp_last else None,
            },
            "dlp_policy": {
                "source": "db" if policy_count > 0 else "env",
                "count": policy_count,
                "last_updated": policy_last.isoformat() if policy_last else None,
            },
            "rate_limit_tiers": {
                "source": "db" if rl_count > 0 else "env",
                "count": rl_count,
                "last_updated": rl_last.isoformat() if rl_last else None,
            },
        }
    }
