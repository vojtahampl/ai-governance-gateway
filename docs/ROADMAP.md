# Roadmap

Public, honest, and deliberately short. Items get promoted from here by a
release note, never silently. "Tracked in ROADMAP" references across the
docs point at this file.

## Next (design decisions pending)

- **GDPR art. 17 erasure vs. the tamper-evident chain** — erasing hashed
  fields currently breaks verification of those records (documented in
  PRIVACY.md). Decision pending: crypto-erasure (per-subject key, erase =
  drop the key) vs. anchored re-hash. Until then erasure responses document
  the trade-off.
- **HA beyond 1×1** — leader election for the 7 background tasks (Postgres
  advisory lock, the primitive the chain already trusts), Prometheus
  multiprocess mode, Redis-backed alert dedup. See docs/HA.md for what
  already tolerates replicas.

## Planned

- Role identity keyed by immutable `oid`/`sub` instead of e-mail (UPN rename
  today breaks role continuity — docs/IDENTITY.md "Known limits").
- SCIM provisioning for client/agent lifecycle (today: admin API + CLI).
- Okta collector for agentspm (second IdP; Keycloak path is proven via the
  e2e harness here).
- DSAR helper: lookup by UPN/alias across audit + conversations.
- Register-of-information (DORA) shaped export over the provider registry.
- Example Prometheus alert rules + Grafana dashboard.
- Perimeter (nginx + oauth2-proxy TLS termination) as an optional compose
  profile instead of a host-level install.

## Explicitly not planned

- SaaS/hosted offering (self-hosted only is the product thesis).
- Multi-tenancy (single-org deployments; run one gateway per org).
- Supporting the full OpenAI API surface — the governed subset is the
  product; see "Supported OpenAI subset" in the README.
