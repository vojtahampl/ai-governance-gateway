"""
Dashboard API — usage analytics for admin UI.
All endpoints require the gateway_admin Entra App Role.
"""
import logging
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, Query
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.sso import SSOUser, require_role
from app.config.settings import get_settings
from app.database import get_db

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/v1/admin/dashboard", tags=["dashboard"])

_DEFAULT_DAYS = 30


@router.get("/info")
async def get_gateway_info(
    _user: SSOUser = Depends(require_role("gateway_admin", "config_viewer")),
):
    """Gateway version and environment — visible only to admins."""
    settings = get_settings()
    return {
        "version": settings.app_version,
        "environment": settings.environment,
    }


def _defaults(from_date: datetime | None, to_date: datetime | None):
    now = datetime.now(timezone.utc)
    return (
        from_date or now - timedelta(days=_DEFAULT_DAYS),
        to_date or now,
    )


# Local providers are excluded from the cloud cost/usage dashboard.
# They have a different (zero-cost) pricing model and would distort business metrics.
_EXCLUDED_PROVIDERS = ("ollama-local",)


def _where(from_date, to_date, provider, model, status, client_id=None, user_email=None) -> tuple[str, dict]:
    """Postavi WHERE klauzuli z PEVNYCH fragmentu a hodnoty vrati zvlast.

    Do retezce se nikdy nedostane uzivatelska hodnota — jen jmeno vazaneho
    parametru (`:provider`). Nalezy bandit B608 nad temi dotazy jsou proto
    falesne. Drive se to resilo globalnim `--skip B608` v CI, cimz se kontrola
    vypnula VSUDE — vcetne mist, kde by nalez pravdivy byl. Ted je vyjimka
    cilena na konkretni radek a vlastnost drzi test (`tests/test_sql_binding.py`).
    """
    clauses = [
        "timestamp >= :from_date",
        "timestamp <= :to_date",
        "provider NOT IN ('ollama-local')",   # always exclude local inference
    ]
    params: dict = {"from_date": from_date, "to_date": to_date}
    if provider and provider not in _EXCLUDED_PROVIDERS:
        clauses.append("provider = :provider")
        params["provider"] = provider
    if model:
        clauses.append("model = :model")
        params["model"] = model
    if status:
        clauses.append("response_status = :status")
        params["status"] = status
    if client_id:
        clauses.append("client_id = :client_id")
        params["client_id"] = client_id
    if user_email:
        clauses.append("user_email = :user_email")
        params["user_email"] = user_email
    return " AND ".join(clauses), params


@router.get("/summary")
async def get_summary(
    from_date: datetime | None = Query(default=None, alias="from"),
    to_date: datetime | None = Query(default=None, alias="to"),
    provider: str | None = None,
    model: str | None = None,
    status: str | None = None,
    client_id: str | None = None,
    user_email: str | None = None,
    _user: SSOUser = Depends(require_role("gateway_admin", "config_viewer")),
    db: AsyncSession = Depends(get_db),
):
    from_date, to_date = _defaults(from_date, to_date)
    where, params = _where(from_date, to_date, provider, model, status, client_id, user_email)

    row = (await db.execute(text(f"""
        SELECT
            COUNT(*)                          AS total_requests,
            COALESCE(SUM(input_tokens), 0)    AS total_input_tokens,
            COALESCE(SUM(output_tokens), 0)   AS total_output_tokens,
            COALESCE(SUM(total_tokens), 0)    AS total_tokens,
            COALESCE(SUM(estimated_total_cost), 0) AS total_estimated_cost,
            COALESCE(AVG(latency_ms), 0)      AS avg_latency_ms
        FROM llm_usage_records
        WHERE {where}
    """  # nosec B608 — viz _where(): interpoluje se jen struktura klauzule, hodnoty jdou vzdy pres :bind
    ), params)).one()

    return {
        "total_requests": row.total_requests,
        "total_input_tokens": row.total_input_tokens,
        "total_output_tokens": row.total_output_tokens,
        "total_tokens": row.total_tokens,
        "total_estimated_cost": float(row.total_estimated_cost),
        "avg_latency_ms": float(row.avg_latency_ms),
        "from": from_date.isoformat(),
        "to": to_date.isoformat(),
    }


@router.get("/usage-by-time")
async def get_usage_by_time(
    from_date: datetime | None = Query(default=None, alias="from"),
    to_date: datetime | None = Query(default=None, alias="to"),
    provider: str | None = None,
    model: str | None = None,
    status: str | None = None,
    client_id: str | None = None,
    user_email: str | None = None,
    _user: SSOUser = Depends(require_role("gateway_admin", "config_viewer")),
    db: AsyncSession = Depends(get_db),
):
    from_date, to_date = _defaults(from_date, to_date)
    where, params = _where(from_date, to_date, provider, model, status, client_id, user_email)

    rows = (await db.execute(text(f"""
        SELECT
            DATE_TRUNC('day', timestamp AT TIME ZONE 'UTC') AS day,
            COUNT(*)                                        AS requests,
            COALESCE(SUM(input_tokens), 0)                 AS input_tokens,
            COALESCE(SUM(output_tokens), 0)                AS output_tokens,
            COALESCE(SUM(total_tokens), 0)                 AS total_tokens,
            COALESCE(SUM(estimated_total_cost), 0)         AS estimated_cost
        FROM llm_usage_records
        WHERE {where}
        GROUP BY DATE_TRUNC('day', timestamp AT TIME ZONE 'UTC')
        ORDER BY day ASC
    """  # nosec B608 — viz _where(): interpoluje se jen struktura klauzule, hodnoty jdou vzdy pres :bind
    ), params)).all()

    return {
        "data": [
            {
                "day": row.day.date().isoformat(),
                "requests": row.requests,
                "input_tokens": row.input_tokens,
                "output_tokens": row.output_tokens,
                "total_tokens": row.total_tokens,
                "estimated_cost": float(row.estimated_cost),
            }
            for row in rows
        ]
    }


@router.get("/usage-by-model")
async def get_usage_by_model(
    from_date: datetime | None = Query(default=None, alias="from"),
    to_date: datetime | None = Query(default=None, alias="to"),
    provider: str | None = None,
    model: str | None = None,
    status: str | None = None,
    client_id: str | None = None,
    user_email: str | None = None,
    _user: SSOUser = Depends(require_role("gateway_admin", "config_viewer")),
    db: AsyncSession = Depends(get_db),
):
    from_date, to_date = _defaults(from_date, to_date)
    where, params = _where(from_date, to_date, provider, model, status, client_id, user_email)

    rows = (await db.execute(text(f"""
        SELECT
            model,
            provider,
            COUNT(*)                               AS requests,
            COALESCE(SUM(input_tokens), 0)         AS input_tokens,
            COALESCE(SUM(output_tokens), 0)        AS output_tokens,
            COALESCE(SUM(total_tokens), 0)         AS total_tokens,
            COALESCE(SUM(estimated_total_cost), 0) AS estimated_cost,
            COALESCE(AVG(latency_ms), 0)           AS avg_latency_ms
        FROM llm_usage_records
        WHERE {where}
        GROUP BY model, provider
        ORDER BY total_tokens DESC
    """  # nosec B608 — viz _where(): interpoluje se jen struktura klauzule, hodnoty jdou vzdy pres :bind
    ), params)).all()

    return {
        "data": [
            {
                "model": row.model,
                "provider": row.provider,
                "requests": row.requests,
                "input_tokens": row.input_tokens,
                "output_tokens": row.output_tokens,
                "total_tokens": row.total_tokens,
                "estimated_cost": float(row.estimated_cost),
                "avg_latency_ms": float(row.avg_latency_ms),
            }
            for row in rows
        ]
    }


@router.get("/requests")
async def get_requests(
    from_date: datetime | None = Query(default=None, alias="from"),
    to_date: datetime | None = Query(default=None, alias="to"),
    provider: str | None = None,
    model: str | None = None,
    status: str | None = None,
    client_id: str | None = None,
    user_email: str | None = None,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    _user: SSOUser = Depends(require_role("gateway_admin", "config_viewer")),
    db: AsyncSession = Depends(get_db),
):
    from_date, to_date = _defaults(from_date, to_date)
    where, params = _where(from_date, to_date, provider, model, status, client_id, user_email)
    params["limit"] = limit
    params["offset"] = offset

    rows = (await db.execute(text(f"""
        SELECT
            u.request_id, u.timestamp, u.provider, u.model,
            u.input_tokens, u.output_tokens, u.total_tokens,
            u.estimated_total_cost, u.latency_ms, u.response_status,
            c.name AS client_name, c.key_prefix, p.name AS policy_name,
            u.user_email, u.user_name
        FROM llm_usage_records u
        LEFT JOIN clients c ON c.id = u.client_id
        LEFT JOIN policies p ON p.id = c.policy_id
        WHERE {where}
        ORDER BY u.timestamp DESC
        LIMIT :limit OFFSET :offset
    """  # nosec B608 — viz _where(): interpoluje se jen struktura klauzule, hodnoty jdou vzdy pres :bind
    ), params)).all()

    total_row = (await db.execute(text(f"""
        SELECT COUNT(*) AS total FROM llm_usage_records WHERE {where}
    """  # nosec B608 — viz _where(): interpoluje se jen struktura klauzule, hodnoty jdou vzdy pres :bind
    ), {k: v for k, v in params.items() if k not in ("limit", "offset")})).one()

    return {
        "total": total_row.total,
        "limit": limit,
        "offset": offset,
        "data": [
            {
                "request_id": row.request_id,
                "timestamp": row.timestamp.isoformat(),
                "provider": row.provider,
                "model": row.model,
                "input_tokens": row.input_tokens,
                "output_tokens": row.output_tokens,
                "total_tokens": row.total_tokens,
                "estimated_cost": float(row.estimated_total_cost) if row.estimated_total_cost is not None else None,
                "latency_ms": row.latency_ms,
                "status": row.response_status,
                "client_name": row.client_name,
                "key_prefix": row.key_prefix,
                "policy_name": row.policy_name,
                "user_email": row.user_email,
                "user_name": row.user_name,
            }
            for row in rows
        ],
    }


@router.get("/uptime-history")
async def get_uptime_history(
    days: int = Query(default=90, ge=1, le=365),
    provider: str | None = Query(default=None, description="Filter by provider name"),
    _user: SSOUser = Depends(require_role("gateway_admin", "config_viewer")),
    db: AsyncSession = Depends(get_db),
):
    """Per-day uptime derived from background health checks in provider_health_checks.

    Each day's uptime = percentage of health checks with status 'reachable'.
    Days with no health check records are marked as 'no_data'.
    Optionally filter by provider name.
    """
    now = datetime.now(timezone.utc)
    from_date = now - timedelta(days=days)

    provider_clause = "AND provider = :provider" if provider else ""
    params: dict = {"from_date": from_date, "to_date": now}
    if provider:
        params["provider"] = provider

    rows = (await db.execute(text(f"""
        SELECT
            DATE_TRUNC('day', timestamp AT TIME ZONE 'UTC')::date AS day,
            COUNT(*)                                              AS total,
            COUNT(*) FILTER (WHERE status = 'reachable')          AS ok
        FROM provider_health_checks
        WHERE timestamp >= :from_date AND timestamp <= :to_date
              {provider_clause}
        GROUP BY DATE_TRUNC('day', timestamp AT TIME ZONE 'UTC')::date
        ORDER BY day ASC
    """  # nosec B608 — viz _where(): interpoluje se jen struktura klauzule, hodnoty jdou vzdy pres :bind
    ), params)).all()

    by_day = {row.day: row for row in rows}

    data = []
    for i in range(days):
        d = (from_date + timedelta(days=i + 1)).date()
        if d > now.date():
            break
        row = by_day.get(d)
        if row and row.total > 0:
            pct = round(100.0 * row.ok / row.total, 2)
            status = "ok" if pct >= 99 else "degraded" if pct >= 90 else "down"
            data.append({"day": d.isoformat(), "checks": row.total, "ok": row.ok, "pct": pct, "status": status})
        else:
            data.append({"day": d.isoformat(), "checks": 0, "ok": 0, "pct": 0.0, "status": "no_data"})

    days_with_data = [d for d in data if d["status"] != "no_data"]
    overall_pct = 0.0
    if days_with_data:
        overall_pct = round(sum(d["pct"] for d in days_with_data) / len(days_with_data), 2)

    return {"days": days, "overall_pct": overall_pct, "data": data}


@router.get("/users")
async def get_users(
    _user: SSOUser = Depends(require_role("gateway_admin", "config_viewer")),
    db: AsyncSession = Depends(get_db),
):
    """Return distinct users (email + name) that appear in usage records."""
    rows = (await db.execute(text("""
        SELECT DISTINCT ON (user_email) user_email, user_name
        FROM llm_usage_records
        WHERE user_email IS NOT NULL
        ORDER BY user_email, timestamp DESC
    """  # nosec B608 — viz _where(): interpoluje se jen struktura klauzule, hodnoty jdou vzdy pres :bind
    ))).all()
    return {"users": [{"email": row.user_email, "name": row.user_name} for row in rows]}
