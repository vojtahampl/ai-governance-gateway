"""Fire-and-forget audit logging for admin GET requests."""
import asyncio
import logging
import uuid

from fastapi import Request
from sqlalchemy import text

from app.database import get_session_factory

logger = logging.getLogger(__name__)


async def log_admin_read(request: Request) -> None:
    """Log admin GET request. Fire-and-forget -- never blocks response."""
    if request.method != "GET":
        return
    path = request.url.path
    if not path.startswith("/v1/admin/"):
        return

    # Get user email from SSO header
    email = request.headers.get("X-Auth-Request-Email", "unknown")

    async def _write() -> None:
        try:
            factory = get_session_factory()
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
                        "changes": {"path": path, "method": "GET"},
                    },
                )
                await db.commit()
        except Exception as e:
            logger.debug("Admin read audit failed (non-critical): %s", e)

    asyncio.create_task(_write())
