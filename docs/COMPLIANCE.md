# Compliance tooling map — artifact → regulation → where in the code

The gateway produces **evidence material** for the deployer's own
assessments. It never makes the regulatory decision, and the language lint
(`scripts/language_lint.py`, enforced in CI) machine-blocks any wording
that would promise a regulatory outcome — which, fittingly, is why this
paragraph describes the forbidden phrasing instead of quoting it.

Every row below names the code that backs the claim — if you cannot find
it, the claim is wrong and belongs in a bug report.

## GDPR

| Artifact | Supports | Where |
|---|---|---|
| DSAR access / erasure / portability endpoints | art. 15, 17, 20 | `app/api/v1/compliance/` (admin, RBAC-gated) |
| ROPA generated from live configuration | art. 30 | compliance exports — reads actual providers/retention, not a template |
| DPIA export incl. third-country transfer detection | art. 35; ch. V transfers | compliance exports |
| Breach register with 72 h deadline fields + pre-filled ÚOOÚ notification | art. 33/34 | breach endpoints |
| Retention purge with boundary anchoring + purge log | art. 5(1)(e) storage limitation | `app/retention/purge.py` (and only that path — the one-shot script wraps it) |
| DLP (19 EU/CZ patterns), matched text never persisted | art. 5(1)(c) minimization | `app/dlp/` |
| Log hygiene processor (strips e-mail/secret shapes) | minimization in telemetry | logging config |

Known limitation, stated rather than hidden: art. 17 erasure interacts with
the tamper-evident chain (erasing hashed fields breaks verification of
those records). The design decision — crypto-erasure vs. anchored re-hash —
is tracked as roadmap item C11; until then erasure responses document the
trade-off.

## NIS2 / Czech ZoKB

| Artifact | Supports | Where |
|---|---|---|
| Tamper-evident audit chain + HMAC checkpoints + off-host webhook | logging & integrity expectations | `app/audit/` |
| Incident/breach register with NÚKIB-shaped notification template | incident reporting duties | breach endpoints |
| Measured Statement-of-Applicability export | control accountability | compliance exports |
| Alerting to SIEM (JSON/CEF webhook, SSRF-validated) | detection pipeline integration | `app/alerting/` |

## DORA (financial entities)

| Artifact | Supports | Where |
|---|---|---|
| Exit-strategy endpoint (per-provider substitution data) | exit strategies for ICT services | compliance endpoints |
| Concentration-risk endpoint | ICT concentration risk | compliance endpoints |
| DR drill with measured RTO + restore verification | resilience testing | `scripts/dr-test.sh`, `scripts/verify-restore.sh` |
| For the register of information: this product is *internally supported OSS* (no vendor SLA) | third-party register honesty | README Support section |

## EU AI Act

The gateway itself is **not an AI system** — it is deployer infrastructure.
What it gives a deployer:

| Artifact | Supports | Where |
|---|---|---|
| Complete request/response audit trail with security metadata | art. 12 / 26(6) logging | audit chain |
| Admin visibility, per-client controls, containment modes | art. 14 human oversight *support* | admin API + containment |
| Evidence bundle ZIP for auditors | documentation duties | compliance exports |

The deployer's AI Act assessment (risk class, FRIA, conformity) remains the
deployer's own; the gateway supplies the operational evidence layer under it.

## For procurement / vendor assessment

LICENSE (Apache-2.0) · SECURITY.md (private disclosure, 72 h ack target) ·
SBOM per release (CycloneDX, attached to GitHub Releases) · keyless-signed
images (verification command in UPGRADE.md) · locked, hash-pinned
dependencies · CI gates that fail (trivy/pip-audit/bandit `exit-code: 1`,
secret scan, language lint) · hardening guide (HARDENING.md) · internal
security review rounds with remediation evidence available on request —
not an independent pentest, and not presented as one.
