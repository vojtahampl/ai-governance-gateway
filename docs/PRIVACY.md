# Privacy notes for deployers

What personal data flows through a gateway deployment, who is responsible,
and which built-ins keep the data-protection story workable. Modeled on the
agentspm PRIVACY.md; written for the deployer's DPO.

## Roles

**You (the deploying organization) are the controller** for everything the
gateway processes: prompts, responses, user identities, usage records. The
gateway is self-hosted software — the author operates no service, receives
no telemetry, and is not a processor. Your LLM providers (OpenAI, Anthropic,
Azure, or a local Ollama) ARE processors/sub-processors under your own DPAs
— the DPA registry inside the gateway exists to track exactly that.

## What the gateway stores, and for how long

| Data | Where | Contains personal data? | Retention |
|---|---|---|---|
| Audit records | PostgreSQL `audit_records` | metadata by design: client, model, token counts, risk flags, pattern IDs — **prompt/response text only if conversation storage is enabled** | `AUDIT_LOG_RETENTION_DAYS` (default 90), anchored purge |
| Conversations (admin playground) | PostgreSQL | yes — full message text | same purge framework, per-table override |
| Usage records | PostgreSQL | pseudonymous (client ids) | purge framework |
| DLP findings | audit metadata | pattern IDs and positions, **never the matched text** | with audit records |
| SSO sessions | Redis | e-mail, session token | cookie/session TTL (hours) |
| Logs | stdout → your collector | e-mail/secret shapes stripped by processor | your log pipeline |
| Backups | `backups/*.sql.gz.age` | whatever the DB holds, age-encrypted | your rotation; keep the private key off-host |

## Minimization built-ins (what you can honestly tell your DPO)

- DLP matched text is **never persisted** — findings carry pattern IDs, not
  the sensitive value that triggered them.
- Audit is metadata-first; storing conversation content is a separate,
  deliberate feature, not a side effect.
- Logs pass through a shape-stripping processor (e-mail-like and
  secret-like values are redacted at source).
- Retention is enforced, not declared: the purge cycle deletes per-table,
  records the boundary hash before deleting audit rows, and writes a purge
  log — an audit can show *when* retention ran.

## Data subject requests

DSAR endpoints (admin, RBAC-gated) cover access, erasure and portability
over a subject's records. **Access** returns the record-level copy GDPR
art. 15(3) expects: per-category record lists (audit metadata, usage, and
playground conversations with their content) alongside counts and date
ranges. Audit hash-chain fields are excluded — they are integrity metadata,
not the subject's data. One honest limitation remains: **erasure** of
audit-chained records currently NULLs fields that participate in the record
hash, which makes those records fail chain verification afterwards — a real
design-tension between art. 17 and tamper-evidence. The roadmap decision
(crypto-erasure vs. anchored re-hash) is tracked publicly; until it lands,
document the trade-off in your own records when you process an erasure.

## Transfers

Third-country transfers happen exactly where your provider choice puts
them (e.g. OpenAI/Anthropic US endpoints). The DPIA export detects and
lists third-country providers from your live configuration; the DPA
registry tracks SCCs per provider. A local-only deployment (Ollama
profile) keeps inference entirely inside your boundary — that choice is
yours, and the provider-aware DLP policy is stricter toward cloud
providers for exactly this reason.

## DPIA screening pointer

Deploying the gateway to govern EMPLOYEE AI usage can constitute employee
monitoring in some jurisdictions — run your DPIA screening before rollout
(the DPIA export gives you the data-flow inputs; the assessment is yours).
If you negotiate with works councils / employee representatives, the
metadata-only audit design and the shape-stripped logs are the facts to put
on the table.

## Breach handling

The breach register ships with 24 h/72 h deadline fields and pre-filled
notification templates shaped for the Czech authorities (ÚOOÚ/NÚKIB).
A leak of *your* deployment's database is *your* incident — the register
is the tool, not the process; wire it into your IR runbook.
