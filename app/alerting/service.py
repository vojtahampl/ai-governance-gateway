"""Generalized alerting service — webhook notifications for security events.

Supports: DLP blocks, security blocks, output blocks, approval requests.
Features: rate limiting (max 1 alert per event type per 60s), fire-and-forget via create_task.
SIEM support: JSON and CEF output formats, per-event webhook URLs.
Retry logic: up to 2 retries with exponential backoff (1s, 3s) on 5xx/connection errors.
"""

import asyncio
import logging
import time

import httpx

logger = logging.getLogger(__name__)

# Rate limit: max 1 alert per event_type per 60 seconds
_last_fired: dict[str, float] = {}
_RATE_LIMIT_SECONDS = 60

# Severity mapping: event_type -> (severity_label, cef_severity, category)
_SEVERITY_MAP = {
    "dlp_block_secrets": ("critical", 9, "data-protection"),
    "dlp_block_financial": ("high", 7, "data-protection"),
    "dlp_block_any": ("medium", 5, "data-protection"),
    "security_block": ("high", 7, "threat-detection"),
    "output_block": ("medium", 5, "threat-detection"),
    "auth_failure": ("high", 7, "authentication"),
    "rate_limit_exhaustion": ("medium", 5, "availability"),
    "config_change": ("low", 3, "audit"),
    "approval_created": ("low", 3, "audit"),
}

_SOURCE_VERSION = "1.0.0"


def format_siem_event(event_type: str, payload: dict, fmt: str = "json") -> "dict | str":
    """Format a security event for SIEM ingestion.

    Args:
        event_type: Event type string (e.g. "dlp_block_secrets").
        payload: Raw event payload dict.
        fmt: Output format — "json" (default) or "cef".

    Returns:
        dict for JSON format, str for CEF format.
    """
    severity_info = _SEVERITY_MAP.get(event_type)
    if severity_info:
        severity_label, cef_severity, category = severity_info
    else:
        # Custom rule — extract from payload
        severity_label = payload.get("severity", "medium")
        cef_map = {"critical": 9, "high": 7, "medium": 5, "low": 3}
        cef_severity = cef_map.get(severity_label, 5)
        category = "custom-rule"
    timestamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

    if fmt == "cef":
        # CEF:0|Vendor|Product|Version|SignatureID|Name|Severity|Extension
        name = event_type.replace("_", " ").title()

        def _sanitize(v: str) -> str:
            """Remove pipe characters and newlines that would break CEF encoding."""
            return str(v).replace("|", "").replace("\n", " ").replace("\r", "")

        extension_parts = [
            "src=ai-llm-gateway",
            f"cat={_sanitize(category)}",
            f"rt={_sanitize(timestamp)}",
        ]
        for k, v in payload.items():
            extension_parts.append(f"{_sanitize(k)}={_sanitize(str(v))}")

        extension = " ".join(extension_parts)
        return (
            f"CEF:0|AI-LLM-Gateway|Gateway|{_SOURCE_VERSION}"
            f"|{_sanitize(event_type)}|{_sanitize(name)}|{cef_severity}|{extension}"
        )

    # JSON format (default)
    return {
        "event_type": event_type,
        "source": "ai-llm-gateway",
        "source_version": _SOURCE_VERSION,
        "timestamp": timestamp,
        "severity": severity_label,
        "category": category,
        "details": payload,
    }


async def fire_alert(event_type: str, payload: dict) -> None:
    """Fire alert to configured webhook. Non-blocking, fire-and-forget."""
    asyncio.create_task(_fire_alert_impl(event_type, payload))


#: Udalosti, u kterych uz bylo nahlaseno, ze se alert nema kam odeslat.
#: Logovat to pri kazdem pozadavku by zahltilo log na ceste, ktera je verejne
#: dosazitelna; logovat to vubec ne znamena, ze chybejici kanal je NEVIDITELNY —
#: a prave "tise zahozeny alert" je sam o sobe nalez.
_warned_no_channel: set[str] = set()


def _warn_dropped(event_type: str, reason: str) -> None:
    """Jednou za proces na udalost nahlasi, ze alert nemel kam jit."""
    if event_type in _warned_no_channel:
        return
    _warned_no_channel.add(event_type)
    logger.warning(
        "ALERT ZAHOZEN (%s): %s. Dalsi vyskyty teto udalosti se uz nehlasi.",
        event_type, reason,
    )


async def _fire_alert_impl(event_type: str, payload: dict) -> None:
    """Internal: send alert with rate limiting and error handling."""
    # Rate limit check
    now = time.monotonic()
    last = _last_fired.get(event_type)
    # `0` jako "nikdy neodeslano" nefunguje: `time.monotonic()` je na Linuxu cas
    # od bootu, takze na cerstve nabootovanem hostiteli je `now` mensi nez okno
    # a NEODESLAL BY SE zadny alert prvnich 60 s po startu stroje — tedy presne
    # v okamziku, kdy je nejvetsi sance, ze se neco deje.
    if last is not None and now - last < _RATE_LIMIT_SECONDS:
        logger.debug("Alert rate-limited for event_type=%s", event_type)
        return

    # Load config
    config = await _get_alerting_config()
    if not config:
        _warn_dropped(event_type, "alertovani neni nakonfigurovane")
        return

    # Resolve webhook URL: per-event URL → __default__ → legacy single URL
    webhook_urls: dict = config.get("webhook_urls") or {}
    webhook_url = (
        webhook_urls.get(event_type)
        or webhook_urls.get("__default__")
        or config.get("webhook_url")
    )

    enabled_events = config.get("enabled_events", [])
    fmt = config.get("format", "json")
    raw_auth_header = config.get("auth_header")

    # SIEM sinks (syslog/HEC/...) fire for enabled events independently of the
    # webhook path below (PoC: pluggable transport layer).
    if event_type in enabled_events and await _dispatch_to_sinks(
        event_type, payload, config
    ):
        _last_fired[event_type] = now

    if not webhook_url:
        _warn_dropped(event_type, "neni nastaveny zadny webhook")
        return
    if event_type not in enabled_events:
        _warn_dropped(event_type, "udalost neni v enabled_events")
        return

    # SSRF protection: HTTPS only
    if not webhook_url.startswith("https://"):
        logger.warning("Alerting webhook URL must be HTTPS — skipping: %s", webhook_url[:50])
        return

    _last_fired[event_type] = now

    # Format payload
    formatted = format_siem_event(event_type, payload, fmt=fmt)

    # Build headers — decrypt auth_header if encrypted
    extra_headers: dict[str, str] = {}
    if raw_auth_header:
        from app.crypto import decrypt_value, is_decrypt_failure
        _auth = decrypt_value(str(raw_auth_header))
        if is_decrypt_failure(_auth):
            # T7: `decrypt_value` vraci pri selhani SENTINEL, ne vyjimku. Bez teto
            # kontroly by se do SIEM odeslala hlavicka `Authorization: ***DECRYPT_FAILED***`
            # — tedy pozadavek, ktery prijemce odmitne, a v logu by to vypadalo
            # jako jeho chyba. Hlasite, protoze nedoruceny alert je sam o sobe nalez.
            logger.critical(
                "ALERTING: auth hlavicku nelze desifrovat (%s) — alert %s NEODESLAN. "
                "Nejspis rotovany nebo chybejici CONFIG_ENCRYPTION_KEY.",
                _auth, event_type,
            )
            return
        extra_headers["Authorization"] = _auth

    # SSRF: do opravy se kontrolovalo jen `startswith("https://")`, takze webhook
    # mohl mirit na cloud metadata (169.254.169.254) nebo na vnitrni sluzbu a
    # gateway tam payload odeslala. Kontroluje se az tady, protoze DNS se mezi
    # konfiguraci a odeslanim muze zmenit (rebinding).
    from app.config.settings import get_settings as _get_settings
    from app.security.ssrf import (
        SSRFResolutionError,
        SSRFValidationError,
        validate_url_runtime,
    )

    if not _get_settings().alerting_allow_private_webhook:
        try:
            await validate_url_runtime(webhook_url)
        except SSRFResolutionError as exc:
            # Neprelozitelne jmeno NENI utok, je to porucha. Zahodit kvuli tomu
            # alert by znamenalo, ze docasny vypadek DNS umlci celou detekci —
            # odeslani se tedy zkusi a chybu resi retry logika HTTP klienta.
            logger.warning(
                "Alerting webhook DNS check inconclusive for %s (%s) — attempting delivery",
                event_type, exc,
            )
        except SSRFValidationError as exc:
            # Tady uz se jmeno prelozilo, a to do rozsahu, kam alert nepatri.
            # Radeji neodeslat, nez odeslat na adresu, kterou nekdo podstrcil —
            # ale hlasite, protoze tichy zahozeny alert je stejny problem.
            logger.critical(
                "ALERTING WEBHOOK REFUSED BY SSRF VALIDATION — alert %s NOT delivered: %s",
                event_type, exc,
            )
            return

    # Send with retry logic: max 3 attempts, backoff 1s then 3s on 5xx/connection errors
    _retry_delays = [0, 1, 3]  # delay before attempt 0, 1, 2
    for attempt in range(3):
        if attempt > 0:
            delay = _retry_delays[attempt]
            logger.warning(
                "Alerting webhook retry attempt=%d for %s (sleeping %ds)", attempt, event_type, delay
            )
            await asyncio.sleep(delay)
        try:
            if fmt == "cef":
                async with httpx.AsyncClient(timeout=5) as client:
                    r = await client.post(
                        webhook_url,
                        content=formatted,
                        headers={"Content-Type": "text/plain", **extra_headers},
                    )
            else:
                async with httpx.AsyncClient(timeout=5) as client:
                    r = await client.post(webhook_url, json=formatted, headers=extra_headers or None)
            if r.status_code >= 500:
                logger.warning(
                    "Alerting webhook returned %d for %s (attempt %d)", r.status_code, event_type, attempt + 1
                )
                continue  # retry on 5xx
            if r.status_code >= 400:
                logger.warning(
                    "Alerting webhook returned %d for %s — not retrying (4xx)", r.status_code, event_type
                )
            break  # success or 4xx — stop retrying
        except (httpx.TimeoutException, httpx.ConnectError, httpx.NetworkError) as e:
            logger.warning(
                "Alerting webhook connection error for %s (attempt %d): %s", event_type, attempt + 1, e
            )
            if attempt == 2:
                logger.warning("Alerting webhook exhausted all retries for %s", event_type)
        except Exception as e:
            logger.warning("Alerting webhook failed for %s: %s", event_type, e)
            break  # unexpected error — don't retry


async def _dispatch_to_sinks(event_type: str, payload: dict, config: dict) -> bool:
    """Fan out an enabled event to the configured SIEM sinks (syslog/HEC/...).

    Returns True if at least one sink was configured, so the caller can record
    the rate-limit window even when no webhook is set. A sink failure is logged
    (a dropped alert is itself a finding) but never raised, and one sink failing
    does not stop the others. PoC transport layer: app/alerting/sinks.py.
    """
    from app.alerting.sinks import build_sinks

    sinks = build_sinks(config)
    if not sinks:
        return False
    for sink in sinks:
        try:
            await sink.deliver(event_type, payload)
        except Exception as exc:
            logger.warning(
                "SIEM sink %s failed for %s: %s",
                getattr(sink, "name", "?"), event_type, exc,
            )
    return True


async def _get_alerting_config() -> dict | None:
    """Load alerting config from ConfigStore (cached)."""
    from app.admin_config.config_store import get_config_store

    store = get_config_store()

    async def _loader():
        try:
            from sqlalchemy import select

            from app.admin_config.models import SystemConfig
            from app.database import get_session_factory

            async with get_session_factory()() as db:
                config = {}
                keys_fields = [
                    ("alerting.webhook_url", "webhook_url"),
                    ("alerting.enabled_events", "enabled_events"),
                    ("alerting.webhook_urls", "webhook_urls"),
                    ("alerting.format", "format"),
                    ("alerting.auth_header", "auth_header"),
                    ("alerting.siem_sinks", "siem_sinks"),
                ]
                for key, field in keys_fields:
                    result = await db.execute(select(SystemConfig).where(SystemConfig.key == key))
                    row = result.scalar_one_or_none()
                    if row and row.value:
                        config[field] = row.value
                return config if config else None
        except Exception:
            return None

    return await store.get("alerting_config", _loader)


async def fire_test_alert(event_type: str = "test") -> dict:
    """Send a test alert to verify webhook configuration."""
    config = await _get_alerting_config()
    if not config:
        return {"success": False, "error": "No alerting configuration found"}

    # Resolve webhook URL using same priority as _fire_alert_impl
    webhook_urls: dict = config.get("webhook_urls") or {}
    webhook_url = (
        webhook_urls.get(event_type)
        or webhook_urls.get("__default__")
        or config.get("webhook_url")
    )

    if not webhook_url:
        return {"success": False, "error": "No webhook URL configured"}

    if not webhook_url.startswith("https://"):
        return {"success": False, "error": "Webhook URL must be HTTPS"}

    fmt = config.get("format", "json")
    raw_auth_header = config.get("auth_header")

    extra_headers: dict[str, str] = {}
    if raw_auth_header:
        from app.crypto import decrypt_value, is_decrypt_failure
        _auth = decrypt_value(str(raw_auth_header))
        if is_decrypt_failure(_auth):
            # Testovaci alert je diagnostika — musi hlasit PRAVDU o tom, proc to nejde.
            # Odeslat sentinel by vratilo 401 od prijemce a vypadalo by to na jeho stranu.
            return {
                "success": False,
                "error": (
                    "auth_header nelze desifrovat (" + _auth + ") — "
                    "zkontroluj CONFIG_ENCRYPTION_KEY, nebo hlavicku nastav znovu"
                ),
            }
        extra_headers["Authorization"] = _auth

    try:
        test_payload = {"message": "This is a test alert from AI Governance Gateway."}
        formatted = format_siem_event(event_type, test_payload, fmt=fmt)

        if fmt == "cef":
            async with httpx.AsyncClient(timeout=5) as client:
                r = await client.post(
                    webhook_url,
                    content=formatted,
                    headers={"Content-Type": "text/plain", **extra_headers},
                )
                return {"success": r.status_code < 400, "status_code": r.status_code, "format": fmt}
        else:
            async with httpx.AsyncClient(timeout=5) as client:
                r = await client.post(webhook_url, json=formatted, headers=extra_headers or None)
                return {"success": r.status_code < 400, "status_code": r.status_code, "format": fmt}
    except Exception as e:
        return {"success": False, "error": str(e)}
