# Hardening guide

What the gateway enforces by itself, what the bundled configs add, and the
short list an operator still owns. Written from a hardened reference
deployment, not from aspiration.

## Enforced by the application (you cannot turn these off by accident)

- **Fail-closed audit**: without `AUDIT_HMAC_KEY` the gateway refuses
  requests rather than writing an unverifiable trail.
- **Fail-closed metrics**: `/metrics` returns 401 without `METRICS_TOKEN`.
- **SSO header trust**: identity headers are accepted only from
  `TRUSTED_PROXY_IPS`; with the variable unset, a present SSO header is
  *rejected* (forgery-safe default). JWT verification is JWKS-based, RS256,
  audience + issuer checked; an invalid signature never falls back to
  e-mail-derived roles.
- **Secrets at rest**: API keys stored as HMAC-SHA256; per-client provider
  credentials and alerting auth headers encrypted with
  `CONFIG_ENCRYPTION_KEY`. Rotation caveat: the admin endpoint
  `POST /v1/compliance/rotate-encryption-key` re-encrypts only the
  Fernet-encrypted `system_config` values (`alerting.auth_header`,
  `siem.auth_token`); per-client provider credentials are NOT re-encrypted —
  after a key change they fail loudly (`CredentialError`) and must be
  re-saved via the admin API.
- **Secure defaults**: CORS off unless configured; `LOG_LEVEL=INFO`;
  API docs disabled in production; CSRF header required on mutations;
  security headers (CSP, HSTS, X-Frame-Options, Referrer-Policy) on all
  responses; SSRF validation on outbound webhooks and MCP calls — the host is
  resolved and its IP checked against private ranges immediately before each
  request, and for the MCP proxy a plaintext (`http://`) call is then pinned to
  that validated IP so a DNS rebind between check and connect cannot redirect
  it; a TLS (`https://`) rebind to another IP fails certificate validation
  against the hostname.
- **Log hygiene**: a structlog processor strips e-mail-shaped and
  secret-shaped values from log output.

## Provided by the bundled configs (apply them, they are not optional extras)

- **Compose**: every service runs with `no-new-privileges`, `cap_drop: ALL`
  where possible, the gateway container is `read_only` with tmpfs `/tmp`,
  resource limits on every service, all ports bound to `127.0.0.1` (nothing
  publishes publicly; nginx is the only front door). Demo services sit
  behind an explicit `--profile demo` and never start by default.
- **nginx** (`gateway-site.conf.example` + `ratelimit.conf`): TLS
  termination, `limit_req` zones per path class, `limit_conn`, auth_request
  wiring to oauth2-proxy, no-store on admin HTML. Mind the two traps the
  file documents: sites-enabled must be the file nginx actually loads, and
  behind a CDN you must configure real-IP or the rate limit throttles the
  whole world as one client.
- **Build**: digest-pinned base image, locked dependencies with hashes
  (`--require-hashes` in CI), trivy gate with `exit-code: 1`, keyless-signed
  release images (verify command in UPGRADE.md).

## Still yours (the honest residue)

1. **Keys**: generate distinct values for `SECRET_KEY`,
   `CONFIG_ENCRYPTION_KEY`, `AUDIT_HMAC_KEY`,
   `AUDIT_CHECKPOINT_KEY` (the last two must differ — a shared key would
   let one compromise forge both the chain and its anchor). Prefer
   `NAME_FILE` delivery from your secret manager.
2. **TRUSTED_PROXY_IPS as a /32** of your identity proxy — anything wider
   lets other workloads on the subnet forge identity.
3. **Audit checkpoint off-host**: set `AUDIT_CHECKPOINT_WEBHOOK` so chain
   anchors leave the machine; a checkpoint only on the host it protects is
   a seatbelt bolted to the car thief.
4. **Backups off-host** (`BACKUP_OFFSITE_TARGET`) and the age private key
   stored away from the server.
5. **OS perimeter**: ufw/network policy, fail2ban on SSH, and remember
   Docker bypasses host firewalls for published ports — bind to loopback
   (the shipped compose already does).
6. **Patching cadence**: dependabot PRs still need merging; the pre-push
   and CI gates will tell you when a bump matters.
