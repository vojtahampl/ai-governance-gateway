"""
Background task: forwards audit records to external SIEM endpoint.
Reads from audit_records table, tracks last forwarded ID in system_config.
"""
import asyncio
import logging

import httpx
from sqlalchemy import select, text

from app.admin_config.models import SystemConfig
from app.audit.models import AuditRecord
from app.database import get_session_factory

logger = logging.getLogger(__name__)

FORWARD_INTERVAL_SECONDS = 60
BATCH_SIZE = 100


async def start_siem_forwarder() -> None:
    """Run forever, forwarding new audit records to SIEM."""
    logger.info("SIEM forwarder started (interval=%ds)", FORWARD_INTERVAL_SECONDS)
    await asyncio.sleep(15)  # initial delay

    while True:
        try:
            await _forward_batch()
        except Exception:
            logger.exception("SIEM forwarder cycle failed")
        await asyncio.sleep(FORWARD_INTERVAL_SECONDS)


async def _forward_batch() -> None:
    factory = get_session_factory()
    async with factory() as db:
        # Read config
        endpoint_row = (await db.execute(
            select(SystemConfig).where(SystemConfig.key == "siem.endpoint")
        )).scalar_one_or_none()

        if not endpoint_row or not endpoint_row.value:
            return  # SIEM not configured

        endpoint = str(endpoint_row.value)
        if not endpoint.startswith("https://"):
            return

        # Get auth token
        from app.crypto import decrypt_value, is_decrypt_failure
        auth_row = (await db.execute(
            select(SystemConfig).where(SystemConfig.key == "siem.auth_token")
        )).scalar_one_or_none()
        auth_token = decrypt_value(str(auth_row.value)) if auth_row and auth_row.value else None
        if auth_token is not None and is_decrypt_failure(auth_token):
            # T7: sentinel misto tokenu by se poslal do SIEM jako `Authorization`.
            # Prijemce by davku odmitl, kurzor by se neposunul a vypadalo by to,
            # ze SIEM nebere data — misto toho, ze my nemame cim se autentizovat.
            logger.critical(
                "SIEM FORWARDER: auth token nelze desifrovat (%s) — davka NEODESLANA. "
                "Nejspis rotovany nebo chybejici CONFIG_ENCRYPTION_KEY.",
                auth_token,
            )
            return

        # Get cursor (last forwarded timestamp)
        cursor_row = (await db.execute(
            select(SystemConfig).where(SystemConfig.key == "siem.last_cursor")
        )).scalar_one_or_none()
        last_cursor = str(cursor_row.value) if cursor_row and cursor_row.value else "1970-01-01T00:00:00+00:00"

        # Fetch new records
        rows = (await db.execute(
            select(AuditRecord)
            .where(AuditRecord.timestamp > text("(:cursor)::timestamptz").bindparams(cursor=last_cursor))
            .order_by(AuditRecord.timestamp.asc())
            .limit(BATCH_SIZE)
        )).scalars().all()

        if not rows:
            return

        # Build payload
        events = []
        for r in rows:
            events.append({
                "timestamp": r.timestamp.isoformat() if r.timestamp else None,
                "request_id": r.request_id,
                "client_id": str(r.client_id) if r.client_id else None,
                "model": r.model_requested,
                "provider": r.provider_used,
                "status": r.status,
                "http_status": r.http_status,
                "latency_ms": r.latency_ms,
                "security_risk": r.security_risk_level,
                "security_action": r.security_action,
            })

        # Send
        headers: dict[str, str] = {"Content-Type": "application/json"}
        if auth_token:
            headers["Authorization"] = auth_token

        async with httpx.AsyncClient(timeout=30) as client:
            resp = await client.post(endpoint, json={"events": events}, headers=headers)

        if resp.status_code < 300:
            # Update cursor
            new_cursor = rows[-1].timestamp.isoformat()
            await db.execute(
                text("INSERT INTO system_config (key, value) VALUES ('siem.last_cursor', :val) "
                     "ON CONFLICT (key) DO UPDATE SET value = :val"),
                {"val": new_cursor},
            )
            await db.commit()
            logger.debug("SIEM forwarded %d events", len(events))
        else:
            logger.warning("SIEM forward failed: %d %s", resp.status_code, resp.text[:200])
