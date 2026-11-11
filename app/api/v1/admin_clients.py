"""
Client management API — operator-facing CRUD for gateway clients.
All endpoints require the gateway_admin Entra App Role.

Security invariants enforced here:
- api_key_hash is NEVER included in any response.
- raw API key is returned exactly once (POST 201) and never logged.
- is_admin flag is never surfaced via any response.
- key_prefix (first 8 chars) is safe to expose and log.
"""
import logging
import secrets
import uuid
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.auth.models import Client, Policy
from app.auth.service import hash_api_key
from app.auth.sso import SSOUser, require_role
from app.database import get_db

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/v1/admin/clients", tags=["admin-clients"])

_DEFAULT_DAYS = 30

# Per-session throttle key prefix for client creation (Redis-backed, fails open)
_CREATE_THROTTLE_PREFIX = "admin:client_create:"
_CREATE_THROTTLE_LIMIT = 10
_CREATE_THROTTLE_WINDOW = 60  # seconds


# ---------------------------------------------------------------------------
# Pydantic schemas
# ---------------------------------------------------------------------------

class CreateClientRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=255)
    policy_name: str = Field(..., min_length=1)
    notes: str | None = Field(default=None, max_length=1000)
    expires_at: datetime | None = None


class PatchClientRequest(BaseModel):
    active: bool


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _is_expired(client: Client) -> bool:
    if client.expires_at is None:
        return False
    return client.expires_at < datetime.now(timezone.utc)


def _client_to_dict(client: Client) -> dict:
    """Serialize a Client ORM object to a safe response dict.

    Intentionally excludes: api_key_hash, is_admin, raw key.
    """
    return {
        "id": str(client.id),
        "name": client.name,
        "key_prefix": client.key_prefix,
        "policy_name": client.policy.name,
        "policy_id": str(client.policy_id),
        "active": client.active,
        "created_at": client.created_at.isoformat(),
        "expires_at": client.expires_at.isoformat() if client.expires_at else None,
        "notes": client.notes,
        "created_by": client.created_by,
        "is_expired": _is_expired(client),
    }


async def _check_create_throttle(operator: SSOUser) -> None:
    """Soft throttle: max 10 client creations per operator per 60 seconds.

    Fails open if Redis is unavailable — never blocks legitimate operators
    due to an observability dependency.
    """
    try:
        from app.rate_limiter.service import get_redis
        redis = get_redis()
        key = f"{_CREATE_THROTTLE_PREFIX}{operator.email}"
        count = await redis.get(key)
        if count and int(count) >= _CREATE_THROTTLE_LIMIT:
            raise HTTPException(
                status_code=429,
                detail={
                    "error": {
                        "code": "too_many_requests",
                        "message": "Too many client creation requests. Try again in a minute.",
                    }
                },
            )
    except HTTPException:
        raise
    except Exception as exc:
        logger.warning("Redis unavailable for create throttle check — failing open: %s", exc)


async def _record_create_throttle(operator: SSOUser) -> None:
    try:
        from app.rate_limiter.service import get_redis
        redis = get_redis()
        key = f"{_CREATE_THROTTLE_PREFIX}{operator.email}"
        await redis.incr(key)
        await redis.expire(key, _CREATE_THROTTLE_WINDOW)
    except Exception as exc:
        logger.warning("Redis unavailable for create throttle record — failing open: %s", exc)


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------

@router.post("", status_code=201)
async def create_client(
    body: CreateClientRequest,
    operator: SSOUser = Depends(require_role("gateway_admin")),
    db: AsyncSession = Depends(get_db),
):
    """Create a new client and return the raw API key exactly once."""
    await _check_create_throttle(operator)

    # Validate expires_at is in the future
    if body.expires_at is not None:
        # Normalise to UTC-aware if naive
        exp = body.expires_at
        if exp.tzinfo is None:
            exp = exp.replace(tzinfo=timezone.utc)
        if exp <= datetime.now(timezone.utc):
            raise HTTPException(
                status_code=422,
                detail={"error": {"code": "invalid_expiry", "message": "expires_at must be a future timestamp."}},
            )
        body = body.model_copy(update={"expires_at": exp})

    # Resolve policy by name
    result = await db.execute(select(Policy).where(Policy.name == body.policy_name))
    policy: Policy | None = result.scalar_one_or_none()
    if policy is None:
        raise HTTPException(
            status_code=422,
            detail={"error": {"code": "policy_not_found", "message": f"Policy '{body.policy_name}' not found."}},
        )

    # Generate API key — mirrors scripts/create_client.py exactly
    raw_key = f"gw-{secrets.token_urlsafe(32)}"
    key_prefix = raw_key[:8]
    key_hash = hash_api_key(raw_key)

    client = Client(
        id=uuid.uuid4(),
        name=body.name,
        api_key_hash=key_hash,
        key_prefix=key_prefix,
        policy_id=policy.id,
        policy=policy,
        active=True,
        is_admin=False,
        expires_at=body.expires_at,
        created_by=operator.email,
        notes=body.notes,
    )
    db.add(client)
    await db.commit()
    await db.refresh(client)

    await _record_create_throttle(operator)

    logger.info(
        "client_created",
        extra={
            "event": "client_created",
            "client_id": str(client.id),
            "key_prefix": key_prefix,
            "policy_name": policy.name,
            "created_by": operator,
            "expires_at": body.expires_at.isoformat() if body.expires_at else None,
        },
    )

    return {
        "client": {
            "id": str(client.id),
            "name": client.name,
            "key_prefix": key_prefix,
            "policy_name": policy.name,
            "active": client.active,
            "created_at": client.created_at.isoformat(),
            "expires_at": client.expires_at.isoformat() if client.expires_at else None,
            "notes": client.notes,
            "created_by": client.created_by,
        },
        "api_key": {
            "raw": raw_key,
            "warning": "Store this key securely. It will not be shown again.",
        },
    }


@router.get("")
async def list_clients(
    operator: SSOUser = Depends(require_role("gateway_admin")),
    db: AsyncSession = Depends(get_db),
):
    """List all clients. Never exposes api_key_hash, raw key, or is_admin."""
    result = await db.execute(
        select(Client).options(selectinload(Client.policy)).order_by(Client.created_at.desc())
    )
    clients = result.scalars().all()

    logger.info(
        "clients_listed",
        extra={
            "event": "clients_listed",
            "operator": operator.email,
            "count": len(clients),
        },
    )

    return {
        "clients": [_client_to_dict(c) for c in clients],
        "total": len(clients),
    }


@router.patch("/{client_id}")
async def patch_client(
    client_id: uuid.UUID,
    body: PatchClientRequest,
    operator: SSOUser = Depends(require_role("gateway_admin")),
    db: AsyncSession = Depends(get_db),
):
    """Toggle active status of a client. Only `active` can be changed via this endpoint."""
    result = await db.execute(
        select(Client).options(selectinload(Client.policy)).where(Client.id == client_id)
    )
    client: Client | None = result.scalar_one_or_none()
    if client is None:
        raise HTTPException(
            status_code=404,
            detail={"error": {"code": "client_not_found", "message": "Client not found."}},
        )

    client.active = body.active
    await db.commit()
    await db.refresh(client)

    logger.info(
        "client_status_changed",
        extra={
            "event": "client_status_changed",
            "client_id": str(client.id),
            "key_prefix": client.key_prefix,
            "new_active": body.active,
            "operator": operator.email,
        },
    )

    return {"client": _client_to_dict(client)}


@router.post("/{client_id}/rotate-key", status_code=200)
async def rotate_client_key(
    client_id: uuid.UUID,
    operator: SSOUser = Depends(require_role("gateway_admin")),
    db: AsyncSession = Depends(get_db),
):
    """Rotate a client's API key. The old key remains valid for a 24-hour grace period."""
    result = await db.execute(
        select(Client).where(Client.id == client_id).options(selectinload(Client.policy))
    )
    client: Client | None = result.scalar_one_or_none()
    if client is None:
        raise HTTPException(
            status_code=404,
            detail={"error": {"code": "client_not_found", "message": "Client not found."}},
        )

    # Preserve old key for grace period (24 hours)
    old_prefix = client.key_prefix
    client.previous_key_hash = client.api_key_hash
    client.previous_key_expires_at = datetime.now(timezone.utc) + timedelta(hours=24)

    raw_key = f"gw-{secrets.token_urlsafe(32)}"
    client.key_prefix = raw_key[:8]
    client.api_key_hash = hash_api_key(raw_key)
    await db.commit()
    await db.refresh(client)

    logger.info(
        "client_key_rotated",
        extra={"event": "client_key_rotated", "client_id": str(client_id),
               "old_prefix": old_prefix, "new_prefix": client.key_prefix, "operator": operator.email},
    )

    return {
        "client": _client_to_dict(client),
        "api_key": {
            "raw": raw_key,
            "warning": "Store this key securely. It will not be shown again.",
        },
        "grace_period": {
            "old_key_valid_until": client.previous_key_expires_at.isoformat(),
            "message": "The previous key will remain valid for 24 hours.",
        },
    }


class ExtendExpiryRequest(BaseModel):
    expires_at: datetime


@router.patch("/{client_id}/extend-expiry")
async def extend_client_expiry(
    client_id: uuid.UUID,
    body: ExtendExpiryRequest,
    operator: SSOUser = Depends(require_role("gateway_admin")),
    db: AsyncSession = Depends(get_db),
):
    """Extend or set the expiry date for a client key."""
    expires_at = body.expires_at
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)
    if expires_at <= datetime.now(timezone.utc):
        raise HTTPException(status_code=422, detail={"error": {"code": "invalid_expiry", "message": "Expiry date must be in the future."}})

    result = await db.execute(
        select(Client).where(Client.id == client_id).options(selectinload(Client.policy))
    )
    client: Client | None = result.scalar_one_or_none()
    if client is None:
        raise HTTPException(status_code=404, detail={"error": {"code": "client_not_found", "message": "Client not found."}})

    client.expires_at = expires_at
    await db.commit()
    await db.refresh(client)

    logger.info(
        "client_expiry_extended",
        extra={"event": "client_expiry_extended", "client_id": str(client_id),
               "new_expiry": expires_at.isoformat(), "operator": operator.email},
    )

    return {"client": _client_to_dict(client)}


@router.get("/{client_id}/usage")
async def get_client_usage(
    client_id: uuid.UUID,
    since: datetime | None = Query(default=None),
    until: datetime | None = Query(default=None),
    group_by: str = Query(default="day", pattern="^(day|model)$"),
    operator: SSOUser = Depends(require_role("gateway_admin")),
    db: AsyncSession = Depends(get_db),
):
    """Return per-client usage summary for a given time window."""
    # Verify client exists
    result = await db.execute(select(Client).where(Client.id == client_id))
    client: Client | None = result.scalar_one_or_none()
    if client is None:
        raise HTTPException(
            status_code=404,
            detail={"error": {"code": "client_not_found", "message": "Client not found."}},
        )

    now = datetime.now(timezone.utc)
    since_dt = since or (now - timedelta(days=_DEFAULT_DAYS))
    until_dt = until or now

    # Normalise naive datetimes to UTC
    if since_dt.tzinfo is None:
        since_dt = since_dt.replace(tzinfo=timezone.utc)
    if until_dt.tzinfo is None:
        until_dt = until_dt.replace(tzinfo=timezone.utc)

    params = {
        "client_id": str(client_id),
        "since": since_dt,
        "until": until_dt,
    }

    summary_row = (await db.execute(text("""
        SELECT
            COUNT(*)                               AS total_requests,
            COALESCE(SUM(input_tokens), 0)         AS total_input_tokens,
            COALESCE(SUM(output_tokens), 0)        AS total_output_tokens,
            COALESCE(SUM(total_tokens), 0)         AS total_tokens,
            COALESCE(SUM(estimated_total_cost), 0) AS estimated_total_cost_usd
        FROM llm_usage_records
        WHERE client_id = :client_id::uuid
          AND timestamp >= :since
          AND timestamp <= :until
    """), params)).one()

    if group_by == "day":
        breakdown_rows = (await db.execute(text("""
            SELECT
                DATE_TRUNC('day', timestamp AT TIME ZONE 'UTC')::date::text AS period_or_model,
                COUNT(*)                               AS requests,
                COALESCE(SUM(input_tokens), 0)         AS input_tokens,
                COALESCE(SUM(output_tokens), 0)        AS output_tokens,
                COALESCE(SUM(total_tokens), 0)         AS total_tokens,
                COALESCE(SUM(estimated_total_cost), 0) AS estimated_cost_usd
            FROM llm_usage_records
            WHERE client_id = :client_id::uuid
              AND timestamp >= :since
              AND timestamp <= :until
            GROUP BY DATE_TRUNC('day', timestamp AT TIME ZONE 'UTC')
            ORDER BY DATE_TRUNC('day', timestamp AT TIME ZONE 'UTC') ASC
        """), params)).all()
    else:  # group_by == "model"
        breakdown_rows = (await db.execute(text("""
            SELECT
                model                                  AS period_or_model,
                COUNT(*)                               AS requests,
                COALESCE(SUM(input_tokens), 0)         AS input_tokens,
                COALESCE(SUM(output_tokens), 0)        AS output_tokens,
                COALESCE(SUM(total_tokens), 0)         AS total_tokens,
                COALESCE(SUM(estimated_total_cost), 0) AS estimated_cost_usd
            FROM llm_usage_records
            WHERE client_id = :client_id::uuid
              AND timestamp >= :since
              AND timestamp <= :until
            GROUP BY model
            ORDER BY total_tokens DESC
        """), params)).all()

    logger.info(
        "client_usage_queried",
        extra={
            "event": "client_usage_queried",
            "client_id": str(client_id),
            "operator": operator.email,
            "since": since_dt.isoformat(),
            "until": until_dt.isoformat(),
        },
    )

    return {
        "client_id": str(client_id),
        "client_name": client.name,
        "window": {
            "since": since_dt.isoformat(),
            "until": until_dt.isoformat(),
        },
        "summary": {
            "total_requests": summary_row.total_requests,
            "total_input_tokens": summary_row.total_input_tokens,
            "total_output_tokens": summary_row.total_output_tokens,
            "total_tokens": summary_row.total_tokens,
            "estimated_total_cost_usd": f"{summary_row.estimated_total_cost_usd:.6f}",
        },
        "breakdown": [
            {
                "period_or_model": row.period_or_model,
                "requests": row.requests,
                "input_tokens": row.input_tokens,
                "output_tokens": row.output_tokens,
                "total_tokens": row.total_tokens,
                "estimated_cost_usd": f"{row.estimated_cost_usd:.6f}",
            }
            for row in breakdown_rows
        ],
    }
