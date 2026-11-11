# Architecture Decision Record

## Title

ADR-0006 — Pluggable DLP detectors (bring-your-own detection engine)

## Status

Proposed (PoC on branch `poc/dlp-detector`). Not released. Prepared for external
review before adoption. Sibling of ADR-0005 (SIEM sinks) — same pluggability
move, higher stakes because detection is on the request hot path.

## Context

DLP detection is in-process regex today (`app/dlp/patterns.py` plus DB-loaded
rules via `scan_text_async`). The scan layer already returns a clean
`ScanResult`/`Finding` and a provider-aware policy (`evaluate_async`) turns
findings into an ALLOW/WARN/BLOCK verdict. What's missing is the ability to call
an **external DLP engine** that an enterprise mandates — Google Cloud Sensitive
Data Protection, Microsoft Purview, Nightfall, or an in-house ICAP/HTTP service.

Unlike the SIEM sink, this runs on **every request**, so three concerns are
first-class, not afterthoughts.

## Decision

Add a `Detector` interface (`app/dlp/detectors.py`): `async scan(text, location,
*, db) -> ScanResult`. A `RegexDetector` wraps today's engine (so the default
path is unchanged); an `HttpDetector` POSTs to an external service and maps the
response to `Finding`s. `build_detectors(config)` reads `dlp.detectors` and
`scan_all(...)` runs them concurrently and unions findings. The pipeline's
prompt scan (`chat.py`) calls `scan_all` instead of `scan_text_async`; with no
external detector configured, `scan_all` is exactly `scan_text_async`.

Vendor-neutral external contract:

```
request  -> {"text": <str>, "location": <str>}
response -> {"findings": [{"category", "name"?, "severity"?}, ...]}
```

The three hot-path concerns:

1. **Latency** — each `HttpDetector` has a `timeout`; a slow engine cannot hang
   the request.
2. **Fail-mode** — on timeout/error a detector fails **closed** (raise
   `DlpUnavailableError`; the caller turns it into a `BLOCK` verdict — the
   honest default for a security control) or **open** (log loudly, contribute
   nothing). Chosen per detector via `fail_mode: closed|open`. An *unexpected*
   crash (a bug, not a classified failure) is treated as fail-open so a defect
   can never silently block all traffic.
3. **Data residency / privacy** — an `HttpDetector` forwards prompt text to
   another processor; that is a transfer with GDPR/DPA weight. It is **opt-in**
   (no external detector unless configured) and must be entered in ROPA/DPIA and
   kept region-aware. Flagged here; the ROPA/DPIA wiring is a follow-up.

Example config (`system_config` key `dlp.detectors`):

```json
[
  {"type": "http", "enabled": true,
   "url": "https://dlp.corp.internal/scan",
   "timeout": 2.0, "fail_mode": "closed"}
]
```

## Alternatives Considered

- **Replace regex with the external engine** rather than composing. Rejected:
  the built-in EU/CZ patterns are a differentiator and must keep working
  offline; detectors should union, not substitute.
- **Fail-open by default.** Rejected as the default for a *security* control —
  unscanned text reaching the provider is the failure DLP exists to prevent.
  Fail-open stays available because a flaky mandatory engine must not DoS all
  traffic without the operator explicitly accepting that.
- **Block inside the policy** by inventing a `DLP_UNAVAILABLE` category.
  Rejected: it entangles transport failure with content categories. A typed
  `DlpUnavailableError` mapped to a synthetic `BLOCK` verdict at the call site
  keeps `policy.py` about content.
- **Scan the response too, in this PoC.** Deferred: fail-mode on *already
  delivered* (streamed) content is a different decision; the response path stays
  regex-only here.

## Consequences

- **Positive:** an enterprise's sanctioned DLP plugs in without a fork, composing
  with the built-in regex; the `Detector`/`build_detectors`/`scan_all` shape
  mirrors the SIEM sinks and the collector registry. Default behavior is
  byte-for-byte unchanged (no external detector → regex only), proven by the
  existing chat-pipeline tests still passing.
- **Open / next milestones (for review):**
  1. **Response-side detection** and its fail-mode on delivered content.
  2. **ROPA/DPIA + region gating** for the outbound transfer; per-detector
     allowlist of destinations.
  3. **Reference adapters** for Google DLP / Purview / Nightfall mapping their
     native finding shapes to the contract.
  4. **Partial-result latency budget** — cap total added latency when several
     detectors run, and expose per-detector latency metrics.
  5. **Secrets** — auth to the external engine via the encrypted-config path.
- **Risk:** this is the hot path. Mitigated by opt-in config, concurrent
  execution, a bounded timeout, and fail-open-on-unexpected-crash so a bug
  degrades rather than blocks.
