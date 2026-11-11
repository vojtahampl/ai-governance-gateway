# AI Governance Gateway

Self-hosted governance gateway for Large Language Models. A drop-in,
OpenAI-compatible proxy between your applications and LLM providers, with
cost governance, EU/CZ-aware data loss prevention, a tamper-evident audit
trail and built-in compliance tooling (DSAR, ROPA, DPIA, breach register,
evidence bundles).

Runs in production as the author's own gateway; published as open source
under Apache-2.0.

## Problem

Organizations adopting LLMs face three operational challenges:

- **Cost explosion** — no per-team budgets, no visibility into who spends what
- **Shadow AI** — developers use provider APIs directly, bypassing any governance
- **Data leakage** — sensitive data (credentials, PII, financial info) sent to cloud providers unchecked

And one that surfaces later, in the audit: **nobody can prove what happened** —
which prompts left the building, who approved the spend, whether the log was
tampered with.

## Solution

```
Your App  -->  AI Governance Gateway  -->  OpenAI / Anthropic / Azure / Ollama
               |
               +-- Auth (HMAC-SHA256 API keys + SSO via identity proxy)
               +-- Rate limiting (RPM + daily token budget, 3 tiers)
               +-- DLP scanning (19 patterns, EU/CZ-specific)
               +-- Prompt injection detection (7 pattern categories, risk scoring)
               +-- Cost tracking & dashboards
               +-- Tamper-evident audit chain (hash-linked, anchored, verifiable)
               +-- Compliance endpoints (DSAR, ROPA, DPIA, breach register, DORA)
```

**Drop-in for the chat-completions subset** — point `OPENAI_BASE_URL` at
the gateway. Honest version: the gateway implements a governed SUBSET of the
OpenAI API and **rejects loudly (422, naming the field) anything it will not
honor** — it never silently drops a capability you asked for.

| Supported | Not supported (422) |
|---|---|
| `model`, `messages` (system/user/assistant, string content), `max_tokens`, `temperature`, `stream` (SSE), `metadata` (gateway-side audit correlation) | `tools` / function calling, `response_format`, `top_p`, `n`, penalties, logprobs, multi-part/image content, `name` on messages |

If your client depends on a field from the right column, the gateway is not
a transparent proxy for you yet — that is a roadmap conversation, not a
silent degradation.

## Deployment model — read this before a POC

- **Self-hosted only.** There is no hosted or SaaS offering, and the gateway
  phones home to no one. Your infrastructure, your data, your audit trail —
  a design decision for regulated environments, not a missing feature.
- **Supported topology today: 1 replica × 1 worker** behind the bundled
  nginx + oauth2-proxy perimeter. The audit chain itself serializes writes
  via an advisory lock and would survive replicas; the background tasks and
  metrics registry do not yet — HA is on the roadmap, documented honestly.
- **Identity:** SSO is delegated to oauth2-proxy speaking **generic OIDC**.
  Entra ID is the tested path; Keycloak has a measured e2e pass (incl. a
  control run proving the configurable claim path is what makes it work);
  on-prem AD goes through an OIDC broker. Full matrix, claim config, vault
  delivery and agent identity: [docs/IDENTITY.md](docs/IDENTITY.md).

## How this differs from LiteLLM / Portkey

Honest comparison, verified against both projects' public repos on
2026-11-11 — use them when they fit, they are excellent at what they do:

| | LiteLLM (~63k★) | Portkey Gateway (~13k★, MIT) | **This gateway** |
|---|---|---|---|
| Core strength | unified API to 100+ providers, budgets, admin | routing to 1,600+ models, 50+ guardrails | **governance evidence for regulated EU deployments** |
| Audit trail | logging | logging | **hash-linked, anchored, verifiable chain** (`verify` walks it end-to-end) |
| DLP | generic | guardrails | **EU/CZ-specific**: Czech birth numbers, CZ bank accounts, CZ/SK phones, IBAN |
| Privacy tooling | — | privacy posture marketed in the enterprise tier | **DSAR/ROPA/DPIA/breach-register endpoints in the OSS core**, generated from live config |
| Agent identity | — | — | **ADR-0004**: declared URN, attested by registration, posture feed for agentspm |
| Scale ambition | very high | very high | deliberately narrow: one org, self-hosted, 1×1 topology today |

If you need maximum provider coverage or routing sophistication, pick them.
If an auditor will one day ask *"prove this log was not tampered with and
show me your art. 30 records"* — that is the problem this gateway is built
around.

## Architecture

```mermaid
flowchart LR
    admin["Admin / operator<br/>(human)"]
    app["API client app<br/>(machine)"]

    subgraph identity["Identity and access"]
        proxy["oauth2-proxy<br/>OIDC Authorization Code"]
        idp[("Your IdP<br/>Entra / Keycloak / Okta")]
    end

    subgraph gw["AI Governance Gateway"]
        authz["AuthZ<br/>SSO roles / HMAC API key / scope"]
        rl["Rate limit + token budget"]
        dlp["DLP + prompt-injection scan"]
        pol{"Policy<br/>allow / warn / block"}
        route["Provider adapter + failover"]
        out["Output validation"]
        audit["Tamper-evident audit chain"]
        comp["Compliance API<br/>DSAR / ROPA / DPIA / breach / DORA"]
        ui["Admin UI (SPA)"]
        feed["Signed posture feed"]
    end

    redis[("Redis<br/>limits / sessions")]
    pg[("PostgreSQL<br/>audit / usage / config")]
    prov["LLM providers<br/>OpenAI / Anthropic / Azure / Ollama"]
    siem["SIEM<br/>webhook / syslog / HEC / Sentinel"]
    spm["agentspm<br/>(see pairing below)"]

    admin --> proxy --> idp
    proxy -->|"email + JWT"| authz
    app -->|"Bearer API key"| authz
    authz --> ui
    authz --> comp
    authz --> rl --> dlp --> pol
    pol -->|"allow"| route --> prov
    prov --> out --> audit
    pol -->|"block"| audit
    rl -.- redis
    audit -.- pg
    comp -.- pg
    audit ==>|"alerts"| siem
    feed ==>|"posture-reader scope"| spm
```

### Adapter pattern

Adding a new LLM provider is one adapter file (113–203 LOC today —
measured, not estimated) implementing the `ProviderAdapter` ABC, plus a
registry entry in `app/adapters/registry.py` and, if the provider needs
credentials, a settings field:

```
ProviderAdapter (abstract)
    |
    +-- OpenAIAdapter        (official SDK, streaming, failover)
    +-- AnthropicAdapter     (system message extraction, max_tokens handling)
    +-- AzureOpenAIAdapter   (Entra service principal auth, connection pooling)
    +-- OllamaAdapter        (local inference, relaxed DLP policy)
```

Each adapter normalizes provider-specific formats into `NormalizedRequest` /
`NormalizedResponse`; the rest of the codebase never touches provider SDKs.

### Request pipeline

```
Request --> Auth --> Policy Check --> Rate Limit --> Security Scan --> DLP Scan
    --> Provider Adapter --> Output Validation --> Audit Record --> Response
```

Every stage is independently testable. Synchronous and SSE streaming
responses are supported, with per-chunk delivery.

### Tamper-evident audit chain

Every request lands in an append-only, hash-linked audit chain
(`record_hash` + `prev_hash` over a canonical form), periodically anchored
by HMAC-signed checkpoints that survive container recreation. Retention
purges record the boundary hash before deleting, so the start of the chain
stays provable. `verify` tooling walks the whole chain end-to-end, in
keyset-paginated batches (no length cap).

### Failover

Non-streaming requests automatically fail over to an equivalent model on a
different provider; chains are defined in the model registry and the
original error is preserved if failover also fails.

## Key features

### Cost governance
- Per-client rate limiting: requests per minute (RPM) + daily token budget (TPD)
- Three configurable tiers: restricted / standard / premium
- Pre-check + post-increment — budget checked before the call, tokens counted after
- 80% budget utilization warning threshold

### Data Loss Prevention (DLP)
- 19 regex patterns across 5 categories: SECRETS, PII, FINANCIAL, SENSITIVE_NATIONAL_ID, INTERNAL
- Provider-aware policy: cloud providers get strict blocking, local inference relaxed rules
- EU/CZ-specific detection: Czech birth numbers, CZ bank accounts, CZ/SK phone formats, IBAN
- File upload scanning with text extraction
- Matched text is never persisted — audit records carry pattern IDs and metadata only

### Security
- HMAC-SHA256 API key hashing (keys never stored in plaintext), rotation with 24 h grace period
- Prompt injection detection with 7 pattern categories and 0–100 risk scoring
- Output validation scanning provider responses for leaked secrets
- SSO via oauth2-proxy (generic OIDC; Entra ID tested) with App Role support
- Trusted proxy IP validation preventing SSO header forgery
- Security headers: CSP, HSTS, X-Frame-Options, Referrer-Policy; CSRF protection
- Secure defaults: CORS off unless configured, fail-closed audit, INFO logging

### Compliance tooling (GDPR / NIS2 / DORA)
- **DSAR endpoints**: access, erasure and portability over a subject's records
- **ROPA and DPIA generated from live configuration**, including third-country transfer detection
- **Breach register** with 24 h/72 h deadline fields and pre-filled regulator notification templates (CZ: ÚOOÚ/NÚKIB)
- **Evidence bundle** ZIP for auditors; measured Statement-of-Applicability
- **DORA**: exit-strategy and concentration-risk endpoints; DR test script with measured RTO
- Retention purge with cryptographic anchoring (see audit chain above)

**Pairs with [agentspm](https://github.com/vojtahampl/agentspm)** (same
author, `pip install agentspm`): the gateway enforces and emits a signed
posture feed; agentspm reads it — plus your IdP — into an asset graph and
evidence-grade posture reports. Each stands alone; the pairing is a
versioned, sha256-pinned HTTP contract (`contracts/agentspm/`), not a
dependency.

```mermaid
flowchart TB
    users["Users / apps / agents"]
    providers["LLM providers"]
    siem["SIEM"]
    idp[("Your IdP — Entra")]
    git[("Git hosting")]
    dpo["Security team / DPO"]

    subgraph A["Runtime enforcement — ai-governance-gateway"]
        gw["Gateway<br/>SSO / DLP / policy / audit"]
    end
    subgraph B["Posture + evidence — agentspm (CLI, zero-infra)"]
        spm["agentspm<br/>asset graph / OPA / report"]
    end

    users -->|"governed LLM calls"| gw
    gw -->|"LLM"| providers
    gw -->|"alerts"| siem
    gw ==>|"signed posture feed<br/>sha256-pinned HTTP contract"| spm
    idp -->|"read-only"| spm
    git -->|"read-only"| spm
    spm -->|"posture report<br/>md / json / SARIF"| dpo
```

*Each product stands alone (0 cross-imports); the only coupling is the
versioned, sha256-pinned posture feed.*

The gateway gives the deployer **evidence material** for GDPR art. 30/35,
AI Act art. 12/26(6) logging and art. 14 oversight — it does not make the
regulatory assessment for you, and does not claim to.

### Observability
- Complete audit trail in PostgreSQL (every request, successful and failed)
- Security metadata per record: risk level, action taken, matched pattern IDs
- Prometheus metrics endpoint, fail-closed behind a Bearer token
- Structured logging via structlog
- Per-model and per-client usage dashboards with cost breakdown

### Admin UI
- Built-in SPA (Alpine.js) with dark/light mode and EN/CS i18n
- Dashboard: usage analytics, cost tracking, per-model breakdown, latency distribution
- AI Playground: chat interface with streaming, conversation history, file upload
- Client management: CRUD, key rotation, policy assignment, usage sparklines
- Request log with per-request token/cost breakdown

## Tech stack

| Layer | Technology |
|-------|-----------|
| Runtime | Python 3.12, FastAPI, Uvicorn (async) |
| Database | PostgreSQL (asyncpg) + SQLAlchemy ORM |
| Cache | Redis (asyncio) — rate limiting, SSO sessions |
| LLM SDKs | OpenAI, Anthropic (official), httpx (Azure, Ollama) |
| Auth | JWT + HMAC-SHA256 + oauth2-proxy (OIDC SSO) |
| Monitoring | Prometheus + structlog |
| Frontend | Alpine.js SPA, vanilla CSS with oklch design tokens |
| CI/CD | GitHub Actions (ruff + mypy + pytest + pip-audit + bandit + trivy) |
| Deployment | Docker multi-stage (digest-pinned base), docker-compose with profiles |
| Migrations | Alembic |

## Project stats

Every number below is one command away from verification:

```
Tests:          846 test functions in 53 files     (grep -rE '^\s*(async )?def test_' tests/ --include='*.py' | wc -l)
Tests:          843 test functions in 53 files     (grep -rE '^\s*(async )?def test_' tests/ --include='*.py' | wc -l)
Migrations:      27 Alembic revisions              (ls migrations/versions/*.py | wc -l)
Services:         4 core + 3 demo + 1 optional     (docker compose config --services)
Providers:        4 (OpenAI, Anthropic, Azure OpenAI, Ollama)
DLP patterns:    19 in 5 categories                (app/dlp/patterns.py)
Injection:        7 pattern categories             (app/security/patterns.py)
Backend:    ~19,000 LOC Python
Frontend:    ~8,000 LOC (JS + CSS + HTML)
```

## API

### Public endpoints

```
POST /v1/chat/completions    -- OpenAI-compatible chat (Bearer auth)
GET  /v1/models              -- models available to your API key
GET  /health                 -- provider health (no auth; status cached up to 5 min)
GET  /posture/*              -- signed posture feed for agentspm (token auth)
```

Everything else (admin, compliance, dashboards) sits behind the identity
proxy. Interactive API docs at `/api-docs` (filtered public spec).

### Example

```bash
curl -X POST https://gateway.example.com/v1/chat/completions \
  -H "Authorization: Bearer gw-your-api-key" \
  -H "Content-Type: application/json" \
  -d '{
    "model": "gpt-4o",
    "messages": [{"role": "user", "content": "Hello!"}],
    "max_tokens": 256
  }'
```

## Quick start

Honest version: the gateway is **fail-closed by design**, so it needs more
than two variables. All of these are REQUIRED — without `AUDIT_HMAC_KEY` the
gateway refuses requests rather than writing an unverifiable audit trail:

```bash
cp .env.example .env
# REQUIRED — the compose file refuses to start without the identity values:
#   SECRET_KEY, DB_PASSWORD, REDIS_PASSWORD        (generate: secrets.token_urlsafe)
#   CONFIG_ENCRYPTION_KEY                          (encrypts stored credentials)
#   AUDIT_HMAC_KEY                                 (audit chain checkpoints; 32+ chars)
#   ADMIN_JWT_SECRET, METRICS_TOKEN
#   OAUTH2_PROXY_OIDC_ISSUER_URL, OAUTH2_PROXY_CLIENT_ID,
#   OAUTH2_PROXY_CLIENT_SECRET, OAUTH2_PROXY_COOKIE_SECRET,
#   OAUTH2_PROXY_REDIRECT_URL                      (your OIDC IdP)
#   TRUSTED_PROXY_IPS                              (/32 of your identity proxy)
# plus at least one provider: OPENAI_API_KEY / ANTHROPIC_API_KEY / Azure / Ollama

docker compose up -d                       # 4 core services only
docker compose exec gateway alembic upgrade head
```

Gateway: `http://localhost:8000` · Admin UI: `/admin` (behind SSO) · API docs: `/api-docs`

**Evaluate without an IdP** (fastest honest POC — API path only, admin UI
needs SSO by design):

```bash
docker compose -f docker-compose.poc.yml up -d      # gateway + postgres + redis, no OIDC needed
```

Want SSO in the POC? `scripts/keycloak-e2e.sh` spins a full Keycloak +
gateway stack in ~2 minutes and proves the login path end to end.

Optional profiles — **never started by default**:

```bash
docker compose --profile demo up -d              # 3 demo MCP servers (synthetic data)
docker compose --profile local-inference up -d   # Ollama local inference
```

## Documentation

| Doc | What it answers |
|---|---|
| [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) | topology, sizing, managed DBs, observability, backup/DR |
| [docs/UPGRADE.md](docs/UPGRADE.md) | migration policy, CI-tested N-1 path, image verification |
| [docs/IDENTITY.md](docs/IDENTITY.md) | IdP matrix, claim config, AD broker route, secrets delivery |
| [docs/HA.md](docs/HA.md) | why 1×1 today, what already tolerates replicas, roadmap |
| [docs/HARDENING.md](docs/HARDENING.md) | what is enforced, what configs add, what stays yours |
| [docs/COMPLIANCE.md](docs/COMPLIANCE.md) | artifact → regulation map, every claim with its code location |
| [docs/PRIVACY.md](docs/PRIVACY.md) | deployer DPO notes: data, roles, retention, DSAR, transfers |
| [docs/idp/keycloak-e2e-proof.md](docs/idp/keycloak-e2e-proof.md) | measured non-Entra IdP pass |

## Architecture decisions

- **DECISION-001**: Admin API keys blocked from LLM requests (separation of admin and client access)
- **DECISION-002**: Rate limiting uses pre-check + post-increment (budget verified before call, tokens counted after)
- **DECISION-004**: Audit log retention at 90 days with anchored, logged purge
- **DECISION-006**: SSO delegation to oauth2-proxy (gateway trusts identity headers, validates source IP)
- **ADR-0004**: client ≠ agent — the calling agent declares its URN via `X-Agent-Id`; it is never derived from `client_id`

## Run tests

The suite runs the way CI runs it — in containers, against a clean database:

```bash
./scripts/run-tests.sh                 # full suite (expect 800+ tests)
./scripts/run-tests.sh tests/test_rbac.py
```

## Support

Actively developed, **solo maintainer** — support is best-effort via GitHub
Issues; security reports go through the private channel in
[SECURITY.md](SECURITY.md) (acknowledgement target 72 h). There is no SLA and
no commercial support today. For procurement purposes this is *internally
supported OSS*: plan your own operational ownership.

## License

[Apache-2.0](LICENSE).

---

Built by [Vojtech Hampl](https://github.com/vojtahampl)
