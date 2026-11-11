import logging
import os
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.audit import chain
from app.audit.models import AuditRecord
from app.config.settings import get_settings
from app.exceptions import AuditIntegrityError, AuditWriteError

logger = logging.getLogger(__name__)

_hmac_key_warning_logged = False


@dataclass
class AuditContext:
    request_id: str
    status: str
    http_status: int
    latency_ms: int
    client_id: str | None = None
    key_prefix: str | None = None
    client_request_id: str | None = None
    use_case: str | None = None
    model_requested: str | None = None
    provider_used: str | None = None
    prompt_tokens: int | None = None
    completion_tokens: int | None = None
    total_tokens: int | None = None
    provider_request_id: str | None = None
    # Security fields
    security_risk_level: str | None = None
    security_action: str | None = None
    security_pattern_ids: list | None = None
    # Data residency
    data_region: str | None = None
    # DSAR / transparency
    user_email: str | None = None
    # MCP governance fields
    mcp_server_id: str | None = None
    mcp_tool_name: str | None = None
    mcp_params_hash: str | None = None
    mcp_result_status: str | None = None


async def _note_rejection(context: AuditContext) -> None:
    """Zapocita odmitnuti do petiminutoveho okna, kdyz jde o odmitnuti.

    Nikdy nevyhodi vyjimku: pocitadlo je pomocne a nesmi zpusobit, ze se uspesne
    zapsany audit vyhodnoti jako selhani zapisu.
    """
    try:
        from app.security.rejections import REJECTION_STATUSES, record

        if context.status not in REJECTION_STATUSES:
            return
        await record(context.client_id or context.key_prefix, context.status)
    except Exception:
        logger.warning("Rejection counter failed for %s", context.request_id, exc_info=True)


async def write_audit_record(context: AuditContext, db: AsyncSession) -> None:
    """
    Write an audit record to PostgreSQL. Called synchronously before response is returned.
    Logs a critical error but does NOT raise if write fails — gateway response takes priority.
    """
    # timestamp se prirazuje TADY. Drive se spolehal na `server_default=func.now()`,
    # takze v okamziku vypoctu hashe byl jeste None a do kanonikalu sel retezec
    # "None"; verifikace pak dosazovala realne ulozene datum a hash nemohl nikdy
    # odpovidat. Cas zaznamu navic patri k tomu nejpodstatnejsimu, co ma byt
    # tamper-evident, a vazany nebyl vubec.
    record = AuditRecord(
        id=uuid.uuid4(),
        timestamp=datetime.now(timezone.utc),
        request_id=context.request_id,
        client_id=uuid.UUID(context.client_id) if context.client_id else None,
        key_prefix=context.key_prefix,
        client_request_id=context.client_request_id,
        use_case=context.use_case,
        model_requested=context.model_requested,
        provider_used=context.provider_used,
        status=context.status,
        http_status=context.http_status,
        prompt_tokens=context.prompt_tokens,
        completion_tokens=context.completion_tokens,
        total_tokens=context.total_tokens,
        latency_ms=context.latency_ms,
        provider_request_id=context.provider_request_id,
        security_risk_level=context.security_risk_level,
        security_action=context.security_action,
        security_pattern_ids=context.security_pattern_ids,
        data_region=context.data_region,
        user_email=context.user_email,
        mcp_server_id=context.mcp_server_id,
        mcp_tool_name=context.mcp_tool_name,
        mcp_params_hash=context.mcp_params_hash,
        mcp_result_status=context.mcp_result_status,
    )
    # HMAC hash chain — tamper-evident audit log
    global _hmac_key_warning_logged
    hmac_key = os.environ.get("AUDIT_HMAC_KEY", "")
    if hmac_key:
        try:
            # Advisory lock serializes hash-chain writes to prevent race conditions
            await db.execute(text("SELECT pg_advisory_xact_lock(42)"))
            row = await db.execute(
                text(
                    "SELECT record_hash FROM audit_records WHERE hash_version = :v "
                    "ORDER BY timestamp DESC, id DESC LIMIT 1"
                ),
                {"v": chain.CHAIN_VERSION},
            )
            prev = row.scalar_one_or_none()
            # Navazuje se jen na zaznamy teze verze kanonikalu. Navazat v2 na v1
            # hash by znamenalo postavit overitelny retezec na neoveritelnem
            # zaklade; segment v2 proto zacina genesis a hranici drzi kotva.
            prev_hash = prev if prev else chain.GENESIS

            record.prev_hash = prev_hash
            record.record_hash = chain.digest(hmac_key, chain.canonical_record(record, prev_hash))
            record.hash_version = chain.CHAIN_VERSION
        except Exception as e:
            # Zaznam bez hashe je pro verifikaci neviditelny (filtruje na
            # record_hash IS NOT NULL), takze tiche ulozeni vyrabi nedohledatelnou
            # mezeru. Fail-closed: radeji neulozit nez ulozit nedolozitelne.
            logger.critical("AUDIT HASH CHAIN FAILURE — request_id=%s error=%s", context.request_id, e)
            await db.rollback()
            raise AuditIntegrityError(
                "audit hash chain computation failed; record refused"
            ) from e
    elif get_settings().audit_chain_required:
        # Fail-closed default. Drive se jen zalogovalo varovani a zaznamy se
        # ukladaly bez hashe — chain se tim tise vypnul a nikdo to nepoznal.
        logger.critical("AUDIT HASH CHAIN DISABLED — AUDIT_HMAC_KEY not set and chain is required")
        raise AuditIntegrityError(
            "AUDIT_HMAC_KEY not configured and audit_chain_required is true"
        )
    elif not _hmac_key_warning_logged:
        logger.warning(
            "AUDIT_HMAC_KEY not set — hash chain disabled by explicit configuration "
            "(audit_chain_required=false); records are written WITHOUT tamper evidence"
        )
        _hmac_key_warning_logged = True

    try:
        db.add(record)
        await db.commit()
        # Pocitani opakovanych odmitnuti je tady zamerne, a ne v jednotlivych
        # obsluhach chyb: kazda cesta, ktera neco odmitne, konci zapisem auditu,
        # takze jedno misto pokryje chat, admin i MCP a nejde zapomenout na novou
        # cestu. Jeden zaznam = jeden pocet.
        await _note_rejection(context)
    except Exception as e:
        logger.critical(
            "AUDIT WRITE FAILURE — request_id=%s status=%s error=%s",
            context.request_id, context.status, e,
        )
        if context.mcp_server_id:
            logger.critical(
                "MCP AUDIT GAP — server=%s tool=%s — tool call completed but audit record missing",
                context.mcp_server_id, context.mcp_tool_name,
            )
        # Alert se fire-uje pro KAZDE selhani zapisu, ne jen pro MCP cesty:
        # nezaznamenana akce je incident bez ohledu na to, ktera cesta ji vyvolala.
        try:
            from app.alerting.service import fire_alert
            await fire_alert(
                "audit_write_failure",
                {
                    "severity": "critical",
                    "request_id": context.request_id,
                    "status": context.status,
                    "mcp_server_id": context.mcp_server_id,
                    "mcp_tool_name": context.mcp_tool_name,
                    "error": str(e),
                },
            )
        except Exception:
            logger.critical("Failed to fire audit write failure alert")
        await db.rollback()
        # Akce, kterou nelze zaznamenat, se nesmi vykazat jako uspesna.
        raise AuditWriteError(f"audit record for {context.request_id} could not be written") from e
