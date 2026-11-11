# Architecture Decision Record

## Title

ADR-0005 — Pluggable SIEM delivery sinks (enterprise transport layer)

## Status

Proposed (PoC on branch `poc/siem-sink`). Not released. Prepared for external
review before adoption.

## Context

Alerting egress has one shape: an HTTPS `POST` webhook (`app/alerting/service.py`,
`_fire_alert_impl`). The event formatter already supports JSON **and CEF**
(`format_siem_event`), there is per-event-type routing, retry/backoff, SSRF
validation and encrypted auth headers — but a real SOC rarely ingests via an
inbound webhook. The common enterprise channels are:

- **CEF over syslog** (UDP/TCP/TLS) into a collector — the near-universal path;
- **Splunk HTTP Event Collector (HEC)**;
- **Microsoft Sentinel** (Log Analytics / Data Collection Rules);
- optionally **OCSF → AWS Security Lake**.

The independent audit flagged this as GAP-NIS-04 ("single transport; a
syslog-only SOC narrows out"). This is the same shape of problem the identity
layer already solved: one hardcoded mechanism generalized into a documented
interface with a reference implementation per class (see ADR-0004 for the
identity analogue, and the agentspm collector registry for a second precedent).

## Decision

Introduce a small **`Sink`** interface (`app/alerting/sinks.py`): an async
`deliver(event_type, payload)` per transport, instantiated from config by
`build_sinks(config)` reading `alerting.siem_sinks` (a list of
`{type, enabled, ...params}` specs). `fire_alert` fans out to every configured
sink **in addition to** the existing webhook, gated by the same
`enabled_events` and rate-limit window.

Reference transports shipped: **`SyslogSink`** (CEF over RFC 5424 syslog,
UDP/TCP), **`SplunkHecSink`** (HTTP), and **`SentinelSink`** (Microsoft Sentinel
via the Log Analytics Data Collector API, HMAC SharedKey signed). Adding OCSF /
the modern Sentinel DCR+Entra path is a new class implementing the same
protocol.

This PoC is deliberately **additive**: the tested webhook path is untouched, so
its SSRF/retry/encryption guarantees and tests stand unchanged. An absent
`siem_sinks` key yields zero sinks — the webhook remains the default.

Example config (`system_config` key `alerting.siem_sinks`):

```json
[
  {"type": "syslog", "enabled": true, "host": "siem-collector.corp.internal",
   "port": 1514, "protocol": "tcp", "app_name": "ai-governance-gateway"},
  {"type": "splunk_hec", "enabled": true,
   "url": "https://splunk.corp.internal:8088/services/collector",
   "token": "<HEC-token>"}
]
```

## Alternatives Considered

- **Refactor the webhook into a `WebhookSink` now.** Cleaner end state, but it
  rewrites heavily-tested security-sensitive egress (SSRF, retry, header
  encryption) for no new capability today. Deferred: fold the webhook into a
  sink in a follow-up once the interface is settled.
- **A single "generic TCP" sink** and push format choice to config only.
  Rejected: syslog framing, HEC envelopes and Sentinel DCR each need
  transport-specific logic; a thin per-class adapter is clearer than one
  over-parameterized sink.
- **Reuse the webhook SSRF private-IP block for sinks.** Rejected on purpose —
  SIEM collectors legitimately live on private networks. The sink threat model
  is *admin authorization over the config*, not user-supplied destinations, so
  the private-range filter would break the primary use case. A per-sink
  destination allowlist is a reasonable future hardening.

## Consequences

- **Positive:** enterprise SOC ingestion without a webhook bridge; the identity
  "pluggable + reference impl" pattern now exists for egress too, and is the
  template the DLP detector interface will reuse. Fail-soft: one sink erroring
  is logged (a dropped alert is itself a finding) and never stops the others or
  raises into the request path.
- **Open / next milestones (for review):**
  1. **Reliable delivery.** Sinks are fire-and-forget today; a compliance-grade
     feed wants at-least-once with a durable buffer / dead-letter. This is the
     larger remaining piece.
  2. **Secrets.** The HEC token is read from config as-is in the PoC; route it
     through the encrypted-config path the webhook `auth_header` uses.
  3. **TLS syslog** (wrap the TCP socket in `ssl`) and **client-cert** auth.
  3b. **Sentinel via DCR + Entra** (Data Collection Rule/Endpoint, OAuth2) as
     the modern alternative to the Data Collector API shipped here.
  4. **Definable metrics** for threshold rules — extend the
     `threshold_checker` metric catalog so rules can reference any exported
     Prometheus series, not only the current hardcoded set.
- **Data flow:** sinks forward alert *metadata* (the same payloads the webhook
  already sends) — no prompt content — so no new transfer/residency surface
  beyond what the webhook already represents.
