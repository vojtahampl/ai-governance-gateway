"""Fire-and-forget audit logging for admin GET requests."""
import asyncio
import json
import logging
import uuid

from fastapi import Request
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.database import get_session_factory

logger = logging.getLogger(__name__)


async def write_admin_read(
    factory: async_sessionmaker[AsyncSession], email: str, path: str
) -> None:
    """Write one admin_read row into config_change_log.

    `changes` MUST be bound as a JSON *string*: asyncpg cannot encode a
    Python dict into a text/json parameter ("'dict' object has no attribute
    'encode'"). Because this runs in a background task and the failure used
    to be logged at DEBUG, the write failed on every single request and the
    admin_read audit stayed empty in production with no visible trace
    (audit finding, 2026-11-28).
    """
    try:
        async with factory() as db:
            await db.execute(
                text(
                    "INSERT INTO config_change_log "
                    "(id, entity_type, entity_id, action, admin_user_id, changes) "
                    "VALUES (:id, 'admin_read', :entity_id, 'read', :admin, :changes)"
                ),
                {
                    "id": str(uuid.uuid4()),
                    "entity_id": str(uuid.uuid4()),
                    "admin": email,
                    "changes": json.dumps({"path": path, "method": "GET"}),
                },
            )
            await db.commit()
    except Exception as e:
        # WARNING, not DEBUG: a silently dying audit write is exactly how
        # this feature shipped broken. The failure stays non-fatal for the
        # request, but it must be visible in the logs.
        logger.warning("Admin read audit write failed: %s", e)


async def log_admin_read(request: Request) -> None:
    """Log admin GET request. Fire-and-forget -- never blocks response."""
    if request.method != "GET":
        return
    path = request.url.path
    if not path.startswith("/v1/admin/"):
        return

    # Get user email from SSO header
    email = request.headers.get("X-Auth-Request-Email", "unknown")

    try:
        factory = get_session_factory()
    except Exception as e:  # pragma: no cover - systemic misconfiguration
        logger.warning("Admin read audit skipped — session factory unavailable: %s", e)
        return
    asyncio.create_task(write_admin_read(factory, email, path))
