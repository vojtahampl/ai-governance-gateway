"""
Background health poller — pings every registered provider at a fixed interval
and persists the result in provider_health_checks.

Started as an asyncio task from the FastAPI lifespan.
"""
import asyncio
import logging
import time

from sqlalchemy import text

from app.adapters.base import ProviderStatus
from app.adapters.registry import get_adapter_registry
from app.config.settings import get_settings
from app.database import get_session_factory

logger = logging.getLogger(__name__)

POLL_INTERVAL_SECONDS = 300  # 5 minutes

#: Kolikrat se poskytovatel zkusi, nez se zapise `unreachable` (G3).
#: Proc: jeden pokus s 2s timeoutem znamenal, ze PRVNI poll po startu procesu —
#: tedy na studenem TLS, kde bezna latence byla 820-1 290 ms — casto nedobehl,
#: zapsal se `unreachable` a `/health` hlasil `degraded` celych 5 minut do dalsiho
#: pollu. Historicky to byla 3 % vsech pollu (1 110 z 35 013). Jeden neuspesny
#: pokus neni doklad nedosazitelnosti, je to doklad o jednom neuspesnem pokusu.
HEALTH_CHECK_ATTEMPTS = 2

#: Pauza mezi pokusy. Kratka zamerne: cely poll bezi v cyklu po 5 minutach, takze
#: smysl je prekonat studeny handshake, ne cekat na zotaveni poskytovatele.
RETRY_DELAY_SECONDS = 1.0


async def start_health_poller() -> None:
    """Run forever, polling all providers every POLL_INTERVAL_SECONDS."""
    settings = get_settings()
    logger.info("Health poller started (interval=%ds)", POLL_INTERVAL_SECONDS)

    # Short initial delay so the app finishes startup before first poll
    await asyncio.sleep(5)

    while True:
        try:
            await _poll_all_providers(settings)
        except Exception:
            logger.exception("Health poller cycle failed")

        await asyncio.sleep(POLL_INTERVAL_SECONDS)


async def _check_one_provider(
    name: str, adapter, timeout_seconds: float, attempts: int = HEALTH_CHECK_ATTEMPTS
) -> tuple[ProviderStatus, int | None]:
    """Zkusi poskytovatele a vrati (stav, latence). `unreachable` az po vsech pokusech.

    Rozlisuje „neodpovedel do timeoutu" od „nedosazitelny": prvni je duvod ke
    druhemu pokusu, teprve druhy je stav, ktery se zapisuje do historie a hlasi
    se jako `degraded`.
    """
    for attempt in range(1, attempts + 1):
        try:
            t0 = time.monotonic()
            async with asyncio.timeout(timeout_seconds):
                status = await adapter.health_check()
            latency_ms = int((time.monotonic() - t0) * 1000)
            if attempt > 1:
                logger.warning(
                    "Health check %s uspel az na %d. pokus (%d ms) — "
                    "prvni pokus neodpovedel do %.1f s",
                    name, attempt, latency_ms, timeout_seconds,
                )
            return status, latency_ms
        except TimeoutError:
            if attempt < attempts:
                logger.info(
                    "Health check %s neodpovedel do %.1f s (pokus %d/%d) — zkousim znovu",
                    name, timeout_seconds, attempt, attempts,
                )
                await asyncio.sleep(RETRY_DELAY_SECONDS)
                continue
            logger.warning(
                "Health check %s neodpovedel do %.1f s ani po %d pokusech — "
                "zapisuji unreachable", name, timeout_seconds, attempts,
            )
        except Exception:
            # Chyba, ktera NENI timeout (odmitnute spojeni, chyba TLS, 5xx od
            # poskytovatele) — opakovat ji take, protoze jednorazove selhani
            # spojeni je stejne tak docasne jako timeout.
            if attempt < attempts:
                logger.info(
                    "Health check %s selhal (pokus %d/%d) — zkousim znovu",
                    name, attempt, attempts, exc_info=True,
                )
                await asyncio.sleep(RETRY_DELAY_SECONDS)
                continue
            logger.warning(
                "Health check %s selhal po %d pokusech — zapisuji unreachable",
                name, attempts, exc_info=True,
            )
    return ProviderStatus.UNREACHABLE, None


async def _poll_all_providers(settings) -> None:
    registry = get_adapter_registry()
    session_factory = get_session_factory()

    async with session_factory() as db:
        for name, adapter in registry.items():
            status, latency_ms = await _check_one_provider(
                name, adapter, settings.health_check_timeout_seconds
            )

            await db.execute(
                text("""
                    INSERT INTO provider_health_checks (provider, status, latency_ms)
                    VALUES (:provider, :status, :latency_ms)
                """),
                {"provider": name, "status": status.value, "latency_ms": latency_ms},
            )

        await db.commit()

    logger.debug("Health poll complete: %d providers checked", len(registry))


async def get_latest_provider_statuses() -> dict[str, str]:
    """Return the most recent health check status for each provider from DB.

    Falls back to empty dict if no records exist yet.
    """
    session_factory = get_session_factory()
    async with session_factory() as db:
        rows = (await db.execute(text("""
            SELECT DISTINCT ON (provider) provider, status
            FROM provider_health_checks
            ORDER BY provider, timestamp DESC
        """))).all()
    return {row.provider: row.status for row in rows}
