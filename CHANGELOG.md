# Changelog

All notable changes to the AI Governance Gateway are documented here. The
format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
Release notes are written before the tag, never after.

## [Unreleased]

## [2.2.2] - 2026-11-28

Gateway-integration fixes from the 2026-11-28 audit. The posture feeds move
to agentspm contract **0.2.0** (backwards-compatible optional additions).

### Added
- Posture events carry `attested` (contract 0.2.0): true only when the
  declaring client held a registration for the exact client-and-URN pair at
  declaration time. `agent_id` alone is a caller claim; consumers gate trust
  on `attested`.
- `GET /posture/events` emits `X-Posture-Chain-Epoch` (a per-database
  instance nonce + projection version + a counter bumped on each
  `audit_records` retention purge) and `X-Posture-Events-Truncated`. A
  consumer re-anchors on an epoch change instead of reading the rebuilt chain
  as tampering forever, and sees a truncated feed as degraded, not healthy.

### Fixed
- Admin read-audit actually writes now: the `config_change_log` INSERT bound
  a Python dict to a JSONB column, so every write raised under asyncpg and
  the exception was swallowed at DEBUG — the table had zero `admin_read` rows
  in production. The payload is JSON-serialised and the failure logs at
  WARNING (verified against the live database).
- Event `tool_id` derives from the MCP server **name**, matching the
  inventory, so events and inventory join on the same Tool URN.
- Inventory `ETag` is computed over content with timestamps stripped, so a
  matching `If-None-Match` yields 304 on a live instance (previously the
  per-request `collected_at` changed the ETag every second).
- `rotate-encryption-key` now also rotates `siem.auth_token`, and its
  docstrings state exactly which secrets it rotates and that per-client
  provider credentials are intentionally out of scope.
- `opentelemetry-api` 1.45.1 → 1.45.2 (CVE-2026-126360).
- Container base image restored to a consistent, digest-pinned
  `python:3.12-slim` (debian 13.8). The image previously pinned a
  `python:3.15-slim` base while the multi-stage copy still referenced
  `python3.12` site-packages paths, so the image could not build; the fresh
  3.12 digest also clears a fixed `apt` advisory.

### Removed
- Dead admin-auth configuration: `ADMIN_JWT_SECRET`, `ADMIN_UI_USERNAME`,
  `ADMIN_UI_PASSWORD_HASH` (no code ever read them; admin surfaces are
  protected by the SSO trusted-proxy path) and `scripts/hash_admin_password.py`.

### Changed
- README describes the posture feeds precisely: ETag-protected inventory, a
  hash-chained event stream (continuity integrity, not a signature), and the
  JWS-signed approved-agents list; "HMAC-signed" checkpoints reworded to
  "HMAC-chained" (a MAC, not a signature).

## [2.2.1] - 2026-11-11

Final adoption-audit follow-ups: a deployment fix, two capability fixes on
flagship paths the audit flagged, and documentation corrections. The OpenAI
API surface is unchanged.

### Fixed
- Compose (both files) now reference the published, cosign-signed ghcr image
  (`image: ghcr.io/vojtahampl/ai-governance-gateway:${GATEWAY_VERSION:-…}`)
  alongside `build:`. Both were previously build-only, so
  `docker compose pull gateway` was a no-op and the documented upgrade
  procedure silently left you on the old version.
- `verify` now walks the **whole** chain in keyset-paginated batches instead
  of only the first `limit` records (`app/audit/verification.py`); the README
  “walks it end-to-end” claim holds for any chain length. `limit` is the batch
  size, not a ceiling.
- DSAR **access** export now returns the record-level copy GDPR art. 15(3)
  expects (per-subject audit/usage/conversation records), not only counts and
  date ranges (`app/api/v1/compliance/dsar.py`). Audit hash-chain fields are
  excluded as non-personal.

### Changed — docs now match the code
- `docs/IDENTITY.md`: the JWT path is fail-closed on bad **signature or
  expiry** (401); a wrong audience, undecodable token, or JWKS outage falls
  back to the e-mail allow-list (bounded — empty by default → `gateway_user`
  only). The blanket “fail-closed” claim is corrected and the fallback is
  documented under “Known limits”.
- README: the displayed test-count command is now anchored so it reports the
  same number the stats line claims; stats refreshed to 835 functions / 52
  files.

### Added
- `.env.example`: `GATEWAY_VERSION` to pin or override the image tag.
- Tests for the two capability fixes: chain verification across batch
  boundaries (incl. tamper detected in a later batch) and the record-level
  DSAR export (DSAR paths were previously untested — GAP-GDPR-06).


## [2.2.0] - 2026-11-11

First public release. The 2.2 line reflects the internal version history
(the gateway has run in production as the author's own deployment since
mid-2026); the public tree starts from a clean, fully-scanned commit.

### Highlights
- OpenAI-compatible chat-completions proxy with **fail-loud semantics**:
  unsupported OpenAI fields (tools, response_format, top_p, n) are rejected
  with a 422 naming the field — never silently dropped. The supported
  subset is documented in the README.
- **Tamper-evident audit chain**: hash-linked records, HMAC-signed
  checkpoints surviving container recreation, anchored retention purge,
  end-to-end `verify` tooling.
- **EU/CZ-aware DLP** (19 patterns incl. Czech birth numbers, CZ bank
  accounts, CZ/SK phones, IBAN); matched text is never persisted.
- **Compliance tooling in the OSS core**: DSAR access/erasure/portability,
  ROPA and DPIA generated from live configuration, breach register with
  ÚOOÚ/NÚKIB-shaped templates, DORA exit-strategy and concentration-risk
  endpoints, auditor evidence bundle.
- **Identity**: generic OIDC via oauth2-proxy (Entra ID tested, Keycloak
  proven by a committed e2e transcript, on-prem AD via broker), configurable
  role/scope claim paths, `NAME_FILE` secret delivery, admin API for agent
  registrations (ADR-0004 attestation).
- **Operations**: single honest topology (1×1) with a documented HA
  roadmap, CI-tested N-1 migration path, `RUN_MIGRATIONS=auto|never`,
  age-encrypted backups with a verified restore drill, keyless-signed
  container images on GHCR with CycloneDX SBOM per release.
- Operational logs strip e-mail- and secret-shaped values at source.

[Unreleased]: https://github.com/vojtahampl/ai-governance-gateway/compare/v2.2.0...HEAD
[2.2.0]: https://github.com/vojtahampl/ai-governance-gateway/releases/tag/v2.2.0
