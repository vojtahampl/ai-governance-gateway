"""
Retention purge background task — deletes aged rows from audit/usage tables
every PURGE_INTERVAL_SECONDS.

Retention period is read from system_config (key: retention.<table>) with
JSON value {"retention_days": N}, falling back to settings.audit_log_retention_days.

Started as an asyncio task from the FastAPI lifespan.
"""
import asyncio
import logging
import time
from datetime import datetime, timedelta, timezone

import structlog
from sqlalchemy import text

from app.config.settings import get_settings
from app.database import get_session_factory

logger = structlog.get_logger(__name__)

PURGE_INTERVAL_SECONDS = 21600  # 6 hours
_BATCH_SIZE = 500
_PURGEABLE_TABLES: dict[str, str] = {
    "audit_records": "timestamp",
    "llm_usage_records": "timestamp",
    "config_change_log": "created_at",
    "conversations": "updated_at",
}


async def start_retention_purge() -> None:
    """Run forever, purging aged rows every PURGE_INTERVAL_SECONDS."""
    logger.info("Retention purge task started", interval_seconds=PURGE_INTERVAL_SECONDS)

    # Short initial delay so the app finishes startup before first purge run
    await asyncio.sleep(30)

    while True:
        try:
            await _run_purge_cycle()
        except Exception:
            logging.getLogger(__name__).exception("Retention purge cycle failed")

        await asyncio.sleep(PURGE_INTERVAL_SECONDS)


async def _run_purge_cycle() -> None:
    """Execute one full purge cycle across all purgeable tables."""
    from app.alerting.service import fire_alert

    settings = get_settings()
    session_factory = get_session_factory()
    default_retention_days = settings.audit_log_retention_days

    cycle_start = time.monotonic()
    results: dict[str, int] = {}

    async with session_factory() as db:
        # Load per-table retention overrides from system_config
        retention_overrides: dict[str, int] = {}
        try:
            rows = (await db.execute(text(
                "SELECT key, value FROM system_config WHERE key LIKE 'retention.%'"
            ))).all()
            for row in rows:
                table_name = row.key[len("retention."):]
                if isinstance(row.value, dict) and "retention_days" in row.value:
                    retention_overrides[table_name] = int(row.value["retention_days"])
        except Exception:
            logging.getLogger(__name__).warning(
                "Could not load retention overrides from system_config — using defaults"
            )

        for table, ts_column in _PURGEABLE_TABLES.items():
            retention_days = retention_overrides.get(table, default_retention_days)
            # Hranice retence se zmrazi jednou na celou tabulku. Drive se pocitala
            # v kazde davce znovu z CURRENT_TIMESTAMP, takze se behem prorezu
            # posouvala a kotva by neodpovidala tomu, co se skutecne smazalo.
            # Zaroven je ted vazanym parametrem misto interpolace do SQL.
            cutoff = datetime.now(timezone.utc) - timedelta(days=retention_days)

            # U auditu se pred mazanim zapamatuje hranice: hash nejnovejsiho
            # zaznamu, ktery jde pod nuz. Bez nej by prvni prezivsi zaznam
            # ukazoval na neexistujici clanek a zacatek retezce by nebyl dolozitelny.
            boundary = None
            if table == "audit_records":
                boundary = (await db.execute(text(
                    "SELECT record_hash, timestamp FROM audit_records "
                    "WHERE timestamp < :cutoff ORDER BY timestamp DESC, id DESC LIMIT 1"
                ), {"cutoff": cutoff})).first()

            total_deleted = 0
            t0 = time.monotonic()

            while True:
                result = await db.execute(text(
                    f"DELETE FROM {table} WHERE ctid IN ("  # noqa: S608
                    f"  SELECT ctid FROM {table}"
                    f"  WHERE {ts_column} < :cutoff"
                    f"  LIMIT {_BATCH_SIZE}"
                    f")"  # nosec B608 — `table` i `ts_column` jdou vyhradne z modulove konstanty _PURGEABLE_TABLES, nikoli ze vstupu; hranice je vazany parametr :cutoff
                ), {"cutoff": cutoff})
                await db.commit()
                batch_count = result.rowcount
                total_deleted += batch_count
                if batch_count < _BATCH_SIZE:
                    break

            duration_ms = int((time.monotonic() - t0) * 1000)
            results[table] = total_deleted
            logger.info(
                "Retention purge complete",
                table=table,
                rows_deleted=total_deleted,
                retention_days=retention_days,
                duration_ms=duration_ms,
            )

            if table == "audit_records" and total_deleted:
                await _anchor_purged_audit_segment(db, boundary, total_deleted)
                await _bump_posture_chain_epoch(db, total_deleted)
            if total_deleted:
                await _write_purge_log(db, table, total_deleted, retention_days, duration_ms)

    total_duration_ms = int((time.monotonic() - cycle_start) * 1000)
    await fire_alert(
        "data_purge_completed",
        {"tables": results, "duration_ms": total_duration_ms},
    )


async def _bump_posture_chain_epoch(db, records_removed: int) -> None:
    """Zvedne epochu posture retezce (`X-Posture-Chain-Epoch`).

    Posture events se hashuji pri cteni od genesis pres prezivsi radky —
    po prorezu se VSECHNY record_hashe zmeni a konzument s ulozenym stavem
    by to po pravu cetl jako prepsanou historii. Epocha mu rika, ze slo
    o legitimni retenci: na zmenu re-ankoruje misto trvaleho odmitani.
    """
    from sqlalchemy import text

    try:
        await db.execute(
            text(
                "insert into system_config (key, value) "
                "values (:k, to_jsonb(cast('1' as text))) "
                "on conflict (key) do update set value = "
                "to_jsonb(cast(cast(trim(both '\"' from system_config.value::text) "
                "as integer) + 1 as text))"
            ),
            {"k": "posture.chain_epoch"},
        )
        await db.commit()
        logger.info("Posture chain epoch bumped", records_removed=records_removed)
    except Exception:
        await db.rollback()
        logging.getLogger(__name__).critical(
            "POSTURE CHAIN EPOCH BUMP FAILED after purging %d audit records — "
            "posture consumers with stored state will read the rebuilt chain "
            "as tampering",
            records_removed,
            exc_info=True,
        )


async def _anchor_purged_audit_segment(db, boundary, records_removed: int) -> None:
    """Zalozi kotvu pro odriznuty segment auditniho retezce."""
    from app.audit import anchors

    boundary_hash = getattr(boundary, "record_hash", None)
    boundary_timestamp = getattr(boundary, "timestamp", None)
    note = None
    if boundary_hash is None:
        # Hranicni zaznam nemel hash (starsi zaznam nebo zaznam z doby bez klice).
        # Kotva se stejne zalozi, aby hranice nezmizela, ale rika natvrdo, ze
        # dolozit ji nelze. Verifikace to pak vykaze jako mezeru.
        note = "boundary record carried no hash; start of surviving chain is not provable"

    try:
        await anchors.create_anchor(
            db,
            kind=anchors.KIND_RETENTION_PURGE,
            boundary_hash=boundary_hash,
            boundary_timestamp=boundary_timestamp,
            records_removed=records_removed,
            note=note,
        )
        await db.commit()
        logger.info(
            "Audit chain anchor written",
            records_removed=records_removed,
            boundary_provable=boundary_hash is not None,
        )
    except Exception:
        # Prorez uz probehl, takze se tu nema co rollbackovat zpet — ale chybejici
        # kotva znamena nedolozitelny zacatek retezce, a to musi byt videt.
        await db.rollback()
        logging.getLogger(__name__).critical(
            "CHAIN ANCHOR WRITE FAILED after purging %d audit records — "
            "start of the surviving chain is now unprovable",
            records_removed,
            exc_info=True,
        )


async def _write_purge_log(
    db, table: str, rows_deleted: int, retention_days: int, duration_ms: int
) -> None:
    """Zapis do purge_log.

    Tabulka existuje od migrace 021, ale nikdo do ni nepsal — prorez tedy
    nenechaval zadny doklad o tom, co a kdy smazal.
    """
    try:
        await db.execute(
            text(
                "INSERT INTO purge_log (table_name, rows_deleted, retention_days, duration_ms) "
                "VALUES (:table_name, :rows_deleted, :retention_days, :duration_ms)"
            ),
            {
                "table_name": table,
                "rows_deleted": rows_deleted,
                "retention_days": retention_days,
                "duration_ms": duration_ms,
            },
        )
        await db.commit()
    except Exception:
        await db.rollback()
        logging.getLogger(__name__).exception("Could not write purge_log row for %s", table)
