# Changelog

All notable changes to the AI Governance Gateway are documented here. The
format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
Release notes are written before the tag, never after.

## [Unreleased]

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
