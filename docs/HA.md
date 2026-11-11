# High availability — current truth and roadmap

**Supported topology today: exactly 1 gateway replica × 1 uvicorn worker.**
This page exists so nobody discovers the reasons in production.

## What already tolerates replicas

- **The audit chain.** Chain writes are serialized by a Postgres advisory
  lock (`pg_advisory_xact_lock`), so two replicas cannot fork the chain —
  hash linkage would survive horizontal scaling.
- **Rate limiting** state lives in Redis, not process memory.
- **Sessions** (oauth2-proxy) live in Redis.

## What does not (and why the limit is honest)

| Blocker | Effect with 2+ replicas/workers |
|---|---|
| 7 background tasks start **per process** (threshold checker, retention purge, audit checkpoints, SIEM forwarder, health poller, …) with no leader election | duplicate purges/checkpoints/alerts — not data corruption (the chain lock holds), but doubled side effects and noisy evidence |
| Prometheus client registry is per-process, no multiprocess mode | `/metrics` under-reports: you scrape whichever worker answers |
| In-memory alert rate limiting (`_RATE_LIMIT_SECONDS`) is per-process | alert dedup weakens proportionally to replica count |

## Operational guidance now

- Scale **vertically** (the gateway is I/O bound on provider latency; a
  single worker sustains a team-sized load comfortably).
- For resilience, prefer fast restart over replicas: `restart:
  unless-stopped`, health-checked, with the measured DR drill
  (`scripts/dr-test.sh`, reference RTO 16 s) as the backstop.
- If you front multiple *independent* gateway instances (per team/region),
  that works today — they are separate deployments with separate databases
  and separate audit chains, not an HA pair.

## Roadmap to HA (in order)

1. Leader election for background tasks (Postgres advisory-lock based —
   same primitive the chain already trusts).
2. Prometheus multiprocess mode (or an exporter sidecar).
3. Alert rate limiting moved to Redis.
4. Then: N replicas behind the existing nginx, no schema changes expected.
