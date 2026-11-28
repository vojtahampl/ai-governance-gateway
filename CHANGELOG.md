# Changelog

All notable changes to the AI Governance Gateway are documented here. The
format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
Release notes are written before the tag, never after.

## [Unreleased]

## [2.2.4] - 2026-11-28

HIGH and medium fixes from a second, independent clean-room audit (2G*).

### Security
- **2G1 (HIGH): operator containment now halts every path.** `halted` only
  gated `/v1/chat/completions`; the SSO chat (`/v1/admin/proxy/chat`) and the
  MCP proxy kept reaching providers / MCP servers. A shared
  `containment.enforce()` is called by all three paths, and a global handler
  returns `503 service_contained` everywhere. SSO/MCP blocks are audited.
- **2G3: the SSRF guard blocks IPv4-mapped IPv6, 6to4 and NAT64** (e.g.
  `::ffff:127.0.0.1`, `::ffff:169.254.169.254`) and rejects any non-global,
  multicast or reserved address via `not is_global` instead of an enumerated
  blocklist that missed 224.0.0.0/4 and 240.0.0.0/4.
- **2G4: an MCP tool RESULT that trips the injection scanner is blocked**, not
  just audited — the output is the indirect prompt-injection channel, so the
  same policy that gates the input gates the output.

### Fixed
- **2G2: the DSAR erasure response no longer misstates its effect** (it NULLs
  HMAC-covered columns, so `verify-hash-chain` reports a mismatch at each erased
  record; the note now says so plainly — expected, not tampering, chain linkage
  preserved), and by-email erasure matches case-insensitively.

### Known / deferred
- **Crypto-shredding (canonical v3)** stays deferred, and with it teaching
  `verify-hash-chain` to skip authenticated-erased records and continue so a
  DSAR no longer blinds verification to later tampering.

## [2.2.3] - 2026-11-28

Security and hardening fixes from an independent audit (G-series findings).

### Security
- **MCP credential forwarding is restricted (G2).** `credential_env_key` must
  match `^MCP_CRED_[A-Z0-9_]+$`, validated at registration AND before the proxy
  forwards it. Previously a gateway_admin could point it at `AUDIT_HMAC_KEY`,
  `SECRET_KEY`, a provider key or `DATABASE_URL` and have the proxy send that
  secret to an attacker-chosen URL as a Bearer token. The key is now also
  recorded in the config change log.
- **Reference nginx templates no longer accept a spoofed identity (G3).** Every
  `location` that proxies to the gateway without `auth_request` now blanks
  `X-Auth-Request-Email`/`X-Auth-Request-User`, so a client cannot forge the
  SSO identity header from a trusted proxy IP.
- **MCP proxy pins the SSRF-validated IP for plaintext calls (G9).** An
  `http://` MCP request connects to the exact IP the SSRF check just validated,
  closing the check-then-connect DNS-rebinding window; TLS relies on
  certificate validation. The HARDENING doc wording is corrected.
- **Every GitHub Actions `uses:` is pinned to a commit SHA**, including the
  privileged release job (packages:write / id-token:write).

### Fixed
- **Renaming or deleting an MCP server no longer breaks the posture feed
  (X1).** The event `tool_id` derives from the current server name, so a rename
  rewrote every later record hash and consumers saw tail truncation. Renames
  and deletes now bump the chain epoch (and the namespace is part of the
  epoch), so consumers re-anchor with a warning instead.
- **Truncated posture feed raises an alert (G8)** in addition to the
  `X-Posture-Events-Truncated` header.
- **Reachable posture/MCP paths through the reference nginx (G6):**
  `location /posture/` and `location /v1/mcp/` pass `Authorization` through
  without the SSO `auth_request`.
- **Container runs a single worker (G7)** — the only supported topology.
- **Default image tag points at a tag that exists (G5)** — `GATEWAY_VERSION`
  defaults to the shipped release, not the never-published `v2.2.1`.
- Real identifiers in `tests/` and `mcp_servers/` replaced with synthetic
  values (G4); id_token roles are bound to the SSO identity header (GL3);
  the N-1 migration test uses the previous release tag (GL2); the image
  carries `org.opencontainers.image.source` (GL7).

### Known / deferred
- **DSAR erasure vs. the audit chain (G1).** A GDPR erasure still nulls
  HMAC-covered fields, so `verify-hash-chain` reports a mismatch. The correct
  fix (crypto-shredding: hash erasable fields through a salted commitment so
  deletion keeps the chain and external checkpoints valid) is a schema-bearing
  change tracked for a dedicated release, not this patch.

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
