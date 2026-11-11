"""Pluggable SIEM delivery sinks (PoC — enterprise transport layer).

The gateway's alerting egress was a single shape: an HTTPS POST webhook. Real
SOCs ingest differently — CEF over syslog on a collector, Splunk HEC, Microsoft
Sentinel. This module adds a small *sink* interface so transports plug in by
config, the same move the identity layer and the agentspm collectors already
make: one hardcoded shape becomes a documented interface with a reference
implementation per class.

Design notes (for review):

- **Additive.** The existing webhook path in ``service.py`` is untouched; sinks
  fan out alongside it. A follow-up can fold the webhook itself into a
  ``WebhookSink`` for uniformity (ADR-worthy) — deliberately NOT done here to
  keep the tested egress stable.
- **Threat model differs from the webhook.** Sinks target operator-configured
  infrastructure supplied through the RBAC-gated admin config, and SIEM
  collectors legitimately live on private networks. So the private-IP SSRF
  block that guards the *user-reachable* webhook path does **not** apply here —
  the control is admin authorization over the config, not destination-range
  filtering. (A per-sink allowlist is a reasonable future hardening.)
- **Fail-soft delivery.** A sink error is logged (a dropped alert is itself a
  finding) but never raised into the request path; one sink failing does not
  stop the others. Reliable at-least-once delivery (durable buffer / dead
  letter) is the next milestone, tracked separately.
- **Secrets.** For the PoC the Splunk HEC token is read from config as-is;
  production should carry it through the same encrypted-config path the webhook
  ``auth_header`` uses (``app.crypto.decrypt_value``). Flagged, not yet wired.
"""
from __future__ import annotations

import asyncio
import json
import logging
import socket
from dataclasses import dataclass
from datetime import datetime, timezone
from email.utils import formatdate
from typing import Protocol, runtime_checkable

logger = logging.getLogger(__name__)


@runtime_checkable
class Sink(Protocol):
    """A SIEM transport. Implementations format the event for their channel and
    deliver it; they must not raise into the caller (``_dispatch_to_sinks``
    isolates failures, but sinks should still be defensive)."""

    name: str

    async def deliver(self, event_type: str, payload: dict) -> None: ...


def _severity_label(event_type: str) -> str:
    """Severity label for an event, from the service's map (lazy import avoids a
    cycle: service.py imports this module's ``build_sinks``)."""
    from app.alerting.service import _SEVERITY_MAP

    entry = _SEVERITY_MAP.get(event_type)
    return entry[0] if entry else "medium"


# --- CEF over syslog (RFC 5424) ---------------------------------------------

# Facility 10 = security/authorization messages; PRI = facility*8 + severity.
_SYSLOG_FACILITY = 10
_LABEL_TO_SYSLOG_SEVERITY = {"critical": 2, "high": 3, "medium": 4, "low": 6}


@dataclass
class SyslogSink:
    """CEF-over-syslog — the universal SOC transport. Ships the CEF rendering of
    an event to a collector on ``host:port`` over UDP or TCP. TLS framing is a
    documented next step (wrap the TCP socket in ``ssl``)."""

    host: str
    port: int = 514
    protocol: str = "udp"  # "udp" | "tcp"
    app_name: str = "ai-governance-gateway"
    name: str = "syslog"

    async def deliver(self, event_type: str, payload: dict) -> None:
        from app.alerting.service import format_siem_event

        cef = format_siem_event(event_type, payload, fmt="cef")
        frame = self._frame(event_type, str(cef))
        # Blocking socket I/O off the event loop.
        await asyncio.to_thread(self._send, frame)

    def _frame(self, event_type: str, cef: str) -> bytes:
        severity = _LABEL_TO_SYSLOG_SEVERITY.get(_severity_label(event_type), 5)
        pri = _SYSLOG_FACILITY * 8 + severity
        ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        host = socket.gethostname() or "-"
        # RFC 5424: <PRI>VERSION TIMESTAMP HOSTNAME APP-NAME PROCID MSGID SD MSG
        header = f"<{pri}>1 {ts} {host} {self.app_name} - {event_type} - "
        return (header + cef).encode("utf-8")

    def _send(self, frame: bytes) -> None:
        if self.protocol == "tcp":
            with socket.create_connection((self.host, self.port), timeout=5) as sock:
                sock.sendall(frame + b"\n")  # octet-stream framed by newline
        else:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.sendto(frame, (self.host, self.port))


# --- Splunk HTTP Event Collector --------------------------------------------


@dataclass
class SplunkHecSink:
    """Splunk HEC: POST the JSON rendering to the collector endpoint with the
    HEC token. A second reference transport to show the interface is not
    syslog-specific."""

    url: str
    token: str
    verify_tls: bool = True
    app_name: str = "ai-governance-gateway"
    name: str = "splunk_hec"

    async def deliver(self, event_type: str, payload: dict) -> None:
        import httpx

        from app.alerting.service import format_siem_event

        event = format_siem_event(event_type, payload, fmt="json")
        body = {"event": event, "sourcetype": self.app_name, "source": event_type}
        async with httpx.AsyncClient(timeout=5, verify=self.verify_tls) as client:
            resp = await client.post(
                self.url, json=body, headers={"Authorization": f"Splunk {self.token}"}
            )
            resp.raise_for_status()


# --- Microsoft Sentinel (Log Analytics Data Collector API) ------------------


@dataclass
class SentinelSink:
    """Microsoft Sentinel via the Log Analytics HTTP Data Collector API: signs
    the JSON event with the workspace shared key (HMAC-SHA256) and POSTs it to a
    custom table (``log_type`` lands as ``<log_type>_CL``). Self-contained
    (workspace id + shared key); the modern Data Collection Rule / Entra path is
    a documented next adapter (ADR-0005)."""

    workspace_id: str
    shared_key: str
    log_type: str = "AIGatewayAlert"
    name: str = "sentinel"

    async def deliver(self, event_type: str, payload: dict) -> None:
        import httpx

        from app.alerting.service import format_siem_event

        event = format_siem_event(event_type, payload, fmt="json")
        record = (
            {**event, "EventType": event_type}
            if isinstance(event, dict)
            else {"EventType": event_type, "message": str(event)}
        )
        body = json.dumps([record]).encode("utf-8")
        rfc1123 = formatdate(usegmt=True)
        url = (
            f"https://{self.workspace_id}.ods.opinsights.azure.com"
            "/api/logs?api-version=2016-04-01"
        )
        headers = {
            "Content-Type": "application/json",
            "Authorization": self._signature(len(body), rfc1123),
            "Log-Type": self.log_type,
            "x-ms-date": rfc1123,
        }
        async with httpx.AsyncClient(timeout=5) as client:
            resp = await client.post(url, content=body, headers=headers)
            resp.raise_for_status()

    def _signature(self, content_length: int, rfc1123_date: str) -> str:
        """SharedKey authorization header: HMAC-SHA256 over the canonical request
        string, per the Log Analytics Data Collector API spec."""
        import base64
        import hashlib
        import hmac

        canonical = (
            f"POST\n{content_length}\napplication/json\n"
            f"x-ms-date:{rfc1123_date}\n/api/logs"
        )
        decoded_key = base64.b64decode(self.shared_key)
        digest = hmac.new(
            decoded_key, canonical.encode("utf-8"), hashlib.sha256
        ).digest()
        signature = base64.b64encode(digest).decode("utf-8")
        return f"SharedKey {self.workspace_id}:{signature}"


# --- registry ----------------------------------------------------------------


def build_sinks(config: dict) -> list[Sink]:
    """Instantiate the enabled SIEM sinks declared in ``config['siem_sinks']``.

    Each spec is ``{"type": ..., "enabled": true, ...params}``. Unknown types
    and misconfigured specs are skipped with a warning (one bad sink never
    takes the others down); an absent/empty key yields no sinks, so the webhook
    path is the unchanged default.
    """
    specs = config.get("siem_sinks") or []
    sinks: list[Sink] = []
    for spec in specs:
        if not isinstance(spec, dict) or not spec.get("enabled", True):
            continue
        kind = spec.get("type")
        try:
            if kind == "syslog":
                sinks.append(
                    SyslogSink(
                        host=spec["host"],
                        port=int(spec.get("port", 514)),
                        protocol=str(spec.get("protocol", "udp")),
                        app_name=str(spec.get("app_name", "ai-governance-gateway")),
                    )
                )
            elif kind == "splunk_hec":
                sinks.append(
                    SplunkHecSink(
                        url=spec["url"],
                        token=spec["token"],
                        verify_tls=bool(spec.get("verify_tls", True)),
                    )
                )
            elif kind == "sentinel":
                sinks.append(
                    SentinelSink(
                        workspace_id=spec["workspace_id"],
                        shared_key=spec["shared_key"],
                        log_type=str(spec.get("log_type", "AIGatewayAlert")),
                    )
                )
            else:
                logger.warning("Unknown SIEM sink type %r — skipped", kind)
        except (KeyError, ValueError, TypeError) as exc:
            logger.warning("SIEM sink %r misconfigured — skipped: %s", kind, exc)
    return sinks
