# Deployment guide

What a platform team needs to run the gateway in **their** infrastructure.
Everything here was measured on a real deployment; where something is a
limit rather than a feature, it says so.

## Topology

```
Internet → CDN/WAF (optional) → nginx (TLS, rate limits, auth_request)
             → oauth2-proxy (OIDC login, session in Redis)   [humans]
             → gateway :8000                                  [API keys]
                 ├── PostgreSQL 16   (audit chain, usage, config)
                 ├── Redis 7         (rate limits, SSO sessions)
                 └── LLM providers   (OpenAI / Anthropic / Azure / Ollama)
```

**Supported today: 1 gateway replica × 1 uvicorn worker.** See
[HA.md](HA.md) for what breaks with more and what the roadmap is.

## Sizing (measured starting point)

| Component | POC/small team | Notes |
|---|---|---|
| gateway | 2 vCPU / 1 GiB limit | CPU is mostly TLS+JSON; LLM latency dominates |
| postgres | 1 vCPU / 512 MiB | audit rows are small; growth = requests/day × ~2 KB |
| redis | 64–128 MiB | counters + sessions only |
| ollama (optional) | per model; 3 GiB+ for 1–4 B models | `--profile local-inference` |

Provider pass-through is the dominant cost; the stack itself runs in
~10–80 €/month of general-purpose compute for a POC.

## Install (compose, the supported path)

```bash
git clone <repo> && cd ai-llm-gateway    # or docker pull ghcr.io/...:vX.Y.Z
cp .env.example .env                      # fill EVERY required value (README quick start)
docker compose up -d                      # 4 core services
docker compose exec gateway alembic upgrade head   # if RUN_MIGRATIONS=never
curl -fsS localhost:8000/health
```

Then put nginx in front: `nginx/gateway-site.conf.example` +
`nginx/ratelimit.conf` (both carry their own install notes, including the
sites-enabled-symlink trap and CDN real-IP requirements).

### Token-auth paths (agentspm posture feed, MCP proxy)

`/posture/*` and `/v1/mcp/*` are **token-authenticated** (a `Bearer` in the
`Authorization` header — the posture-reader token/OIDC for agentspm, an API
key for MCP), not SSO. The reference `gateway-site.conf.example` gives each
its own `location` block that deliberately sits **outside** `auth_request`:

```
agentspm  ──Authorization: Bearer <posture-reader token>──►  nginx
          ──(location /posture/, no auth_request, Authorization passed
             through, X-Auth-Request-* zeroed)──►  gateway :8000  /posture/*
```

Two things make this work and must not be undone when the perimeter is
edited:

- **Keep `/posture/` and `/v1/mcp/` out of `location /`.** The catch-all
  runs `auth_request` and overwrites `Authorization` with the oauth2-proxy
  token; agentspm's posture-reader token (and the MCP API key) would be lost
  and the feed would 401. The dedicated blocks forward the client's
  `Authorization` verbatim (`proxy_set_header Authorization $http_authorization;`).
- **Every non-`auth_request` block zeros `X-Auth-Request-Email`/`-User`.**
  The gateway trusts those identity headers from its proxy IP
  (`TRUSTED_PROXY_IPS`), so any block that does not derive them from
  oauth2-proxy must blank them, or a client on the trusted network could
  forge an admin identity. The bundled `tests/test_nginx_config.py` fails the
  build if a gateway-facing `location` has neither `auth_request` nor the
  zeroed headers.

Network-wise, agentspm only needs egress to the gateway's public HTTPS vhost;
it never touches oauth2-proxy, Postgres, or Redis.

Profiles — never started implicitly:

```bash
docker compose --profile demo up -d              # demo MCP servers (synthetic data)
docker compose --profile local-inference up -d   # Ollama
```

## External / managed databases

- PostgreSQL: a managed instance works — the app needs an ordinary role
  (no superuser); point `DATABASE_URL` at it. TLS parameters in the DSN are
  **untested by us** — validate in your POC before relying on them.
- Redis: any Redis 7 with AUTH; sessions live in db 1 (oauth2-proxy),
  limits in db 0.
- The bundled backup/DR scripts assume the compose Postgres container;
  with a managed DB use its native backup/PITR instead, and keep
  `scripts/verify-restore.sh` as the template for "prove the restore".

## Secrets

Prefer file delivery over env for anything sensitive: every secret supports
`NAME_FILE` pointers (docker secrets / Vault agent / AKV CSI — see
[IDENTITY.md](IDENTITY.md), "Secrets delivery"). A dangling pointer fails
the boot loudly, by design.

## Observability

- `/metrics` — Prometheus, **fail-closed** behind `METRICS_TOKEN` (401
  without it). Scrape with the token; the perimeter deliberately exempts
  the path from rate limiting so monitoring is not throttled before an
  attacker is.
- `/health` — no auth; provider states are cached by a poller
  (interval 300 s), so it answers about the recent past, not this instant.
- Logs: structlog JSON on stdout; a processor strips e-mail-shaped and
  secret-shaped values. Ship with your usual collector; container log
  rotation is configured in compose (20 MB × 10).
- Alerting: webhook (HTTPS, SSRF-validated) configured at runtime in
  `system_config` — JSON or SIEM (CEF) formats; see admin alerting API.

## Backup & DR

- `scripts/backup.sh` (cron on the host): pg_dump → gzip → **age-encrypt**
  (`BACKUP_AGE_RECIPIENT`); the private key must live OFF the host.
  `BACKUP_OFFSITE_TARGET` rsyncs a copy elsewhere — without it the script
  warns daily, on purpose.
- `scripts/verify-restore.sh`: proves the latest backup restores into a
  scratch database AND is a prefix of the live audit chain.
- `scripts/dr-test.sh`: full restore drill with a measured RTO (reference
  deployment: 16 s on a small VM).
- `scripts/restore.sh` accepts both `.sql.gz` and `.sql.gz.age`
  (`AGE_IDENTITY=/path/to/key`).

## Upgrades

See [UPGRADE.md](UPGRADE.md) — including the CI-tested N-1 migration path
and image signature verification.
