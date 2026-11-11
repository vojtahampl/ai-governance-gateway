"""Pluggable DLP detectors (PoC — bring-your-own detection engine).

Detection today is in-process regex (``patterns.py`` + DB rules). Enterprises
often mandate their sanctioned DLP engine — Google Cloud Sensitive Data
Protection, Microsoft Purview, Nightfall, an in-house ICAP/HTTP service. This
module adds a ``Detector`` interface so an external engine composes with the
built-in regex, the same pluggable move as the SIEM sinks (ADR-0005) and the
identity layer (ADR-0004).

Three things are first-class here because detection sits on the request **hot
path** (every prompt):

1. **Latency.** Each external detector carries a timeout; the hot path must not
   hang on a slow DLP service.
2. **Fail-mode.** On timeout/error an external detector either fails **closed**
   (block the request — the honest default for a security control) or fails
   **open** (allow and log loudly). Configurable per detector, because a flaky
   *mandatory* DLP must not silently DoS all traffic unless the operator chose
   that trade-off.
3. **Data residency / privacy.** An HTTP detector forwards prompt text to
   another processor — a transfer with GDPR/DPA weight (ironic for a DLP
   feature). It is opt-in by config and must be recorded in ROPA/DPIA. See
   ADR-0006.

Scope of this PoC: external detectors run on the **inbound prompt** only, where
fail-closed blocking is clean. The response path stays regex-only; applying
fail-mode to already-delivered content is a separate decision (ADR-0006).
"""
from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass
from typing import Protocol, runtime_checkable

from app.dlp.detector import Finding, ScanResult

logger = logging.getLogger(__name__)


class DlpUnavailableError(Exception):
    """A fail-closed external detector could not produce a verdict. The caller
    must block the request rather than let unscanned text through."""


@runtime_checkable
class Detector(Protocol):
    name: str

    async def scan(self, text: str, location: str, *, db) -> ScanResult: ...


@dataclass
class RegexDetector:
    """The built-in engine: delegates to the existing DB-backed regex scan so
    the default path is byte-for-byte today's behavior."""

    name: str = "regex"

    async def scan(self, text: str, location: str, *, db) -> ScanResult:
        # Lazy import so a test (or an operator wrapper) patching
        # app.dlp.detector.scan_text_async is honored by this delegate too.
        from app.dlp.detector import scan_text_async

        return await scan_text_async(text, location=location, db=db)


@dataclass
class HttpDetector:
    """Calls an external DLP service over HTTP and maps its response into
    ``Finding``s. Vendor-neutral contract:

        request  -> {"text": <str>, "location": <str>}
        response -> {"findings": [{"category", "name"?, "severity"?}]}

    ``fail_closed`` decides what a timeout/error means (see module docstring)."""

    url: str
    name: str = "http"
    timeout: float = 3.0
    fail_closed: bool = True
    verify_tls: bool = True

    async def scan(self, text: str, location: str, *, db) -> ScanResult:
        import httpx

        try:
            async with httpx.AsyncClient(timeout=self.timeout, verify=self.verify_tls) as client:
                resp = await client.post(self.url, json={"text": text, "location": location})
                resp.raise_for_status()
                body = resp.json()
        except Exception as exc:
            return self._on_failure(location, exc)

        return self._map_findings(body, location)

    def _map_findings(self, body: dict, location: str) -> ScanResult:
        """Map the external service's response to a ScanResult. Items without a
        category are ignored; severity defaults to the strict end."""
        result = ScanResult(location=location)
        for item in (body or {}).get("findings") or []:
            category = item.get("category")
            if not category:
                continue
            result.findings.append(
                Finding(
                    pattern_name=item.get("name") or f"{self.name}:{category}",
                    category=str(category),
                    severity=str(item.get("severity") or "high"),
                    location=location,
                )
            )
        return result

    def _on_failure(self, location: str, exc: Exception) -> ScanResult:
        if self.fail_closed:
            logger.error(
                "DLP detector %s unavailable (%s) — FAIL-CLOSED, blocking request",
                self.name, exc,
            )
            raise DlpUnavailableError(f"{self.name}: {exc}") from exc
        logger.error(
            "DLP detector %s unavailable (%s) — FAIL-OPEN, request not scanned by it",
            self.name, exc,
        )
        return ScanResult(location=location)


def build_detectors(config: dict) -> list[Detector]:
    """Always the built-in regex detector, plus any enabled external detectors
    declared in ``config['dlp_detectors']`` (``{type, enabled, ...}``). An
    absent/empty key means regex-only — i.e. today's behavior."""
    detectors: list[Detector] = [RegexDetector()]
    for spec in config.get("dlp_detectors") or []:
        if not isinstance(spec, dict) or not spec.get("enabled", True):
            continue
        kind = spec.get("type")
        try:
            if kind == "http":
                detectors.append(
                    HttpDetector(
                        url=spec["url"],
                        timeout=float(spec.get("timeout", 3.0)),
                        fail_closed=str(spec.get("fail_mode", "closed")) == "closed",
                        verify_tls=bool(spec.get("verify_tls", True)),
                    )
                )
            else:
                logger.warning("Unknown DLP detector type %r — skipped", kind)
        except (KeyError, ValueError, TypeError) as exc:
            logger.warning("DLP detector %r misconfigured — skipped: %s", kind, exc)
    return detectors


async def scan_all(
    text: str, location: str = "prompt", *, db, config: dict | None = None
) -> ScanResult:
    """Run every configured detector and union their findings.

    Detectors run concurrently. A fail-closed external detector that cannot
    produce a verdict raises :class:`DlpUnavailableError` (the caller blocks);
    a fail-open one degrades to contributing nothing. An unexpected crash in a
    detector is treated as fail-open but logged loudly, so a bug can never
    silently block all traffic. With no external detectors this is exactly
    ``scan_text_async``.
    """
    if config is None:
        config = await _get_dlp_detector_config()
    detectors = build_detectors(config)

    results = await asyncio.gather(
        *(d.scan(text, location, db=db) for d in detectors),
        return_exceptions=True,
    )

    merged = ScanResult(location=location)
    for res in results:
        if isinstance(res, DlpUnavailableError):
            raise res
        if isinstance(res, BaseException):
            logger.error("DLP detector crashed, treated as fail-open: %s", res)
            continue
        merged.findings.extend(res.findings)
    return merged


async def _get_dlp_detector_config() -> dict:
    """Load external-detector config (``system_config`` key ``dlp.detectors``)
    via the shared ConfigStore cache. Missing/unreadable -> regex-only."""
    from app.admin_config.config_store import get_config_store

    store = get_config_store()

    async def _loader():
        try:
            from sqlalchemy import select

            from app.admin_config.models import SystemConfig
            from app.database import get_session_factory

            async with get_session_factory()() as db:
                row = (
                    await db.execute(
                        select(SystemConfig).where(SystemConfig.key == "dlp.detectors")
                    )
                ).scalar_one_or_none()
                return {"dlp_detectors": row.value} if row and row.value else {}
        except Exception:
            return {}

    return await store.get("dlp_detector_config", _loader)
