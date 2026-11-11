# Identity integration guide

How the gateway authenticates humans and services, which IdPs are supported
at what level of evidence, and how to connect yours. Honest version: there
is exactly one *tested* IdP, one *proven-generic* path, and one *documented
route* for on-prem AD — the matrix below says which is which.

## Architecture in one paragraph

The gateway never speaks to your IdP directly for login. **oauth2-proxy**
(bundled in docker-compose) handles the OIDC Authorization Code flow and
forwards two things per request: the authenticated e-mail
(`X-Auth-Request-Email`) and the user's JWT (`Authorization: Bearer`).
The gateway then (1) accepts those headers **only from
`TRUSTED_PROXY_IPS`** — a /32 in production, (2) verifies the JWT against
your IdP's JWKS (`SSO_JWKS_URL`, RS256, audience + issuer checked). A bad **signature or expiry** is rejected with
401; other token failures (wrong audience, undecodable token, a JWKS
outage) fall back to the e-mail allow-list rather than failing closed —
see “Known limits”. It then (3) extracts roles through a **configurable
claim path**.
API clients (machines) use gateway-issued HMAC API keys instead and are not
IdP-coupled at all; the posture feed accepts OIDC client-credentials tokens
through the same JWKS with a configurable scope claim.

## IdP matrix — what is tested vs. supported vs. routed

| IdP | Status | Evidence | Config |
|---|---|---|---|
| **Microsoft Entra ID** | **Tested** (runs in the author's production) | production deployment | defaults: `SSO_ROLES_CLAIM=roles`, `POSTURE_SCOPE_CLAIM=scp`; App Roles carry gateway roles |
| **Keycloak** | **Proven via e2e** (not run in production) | [keycloak-e2e-proof.md](idp/keycloak-e2e-proof.md) — measured 200/403/403 incl. a control run showing the claim path is load-bearing | `SSO_ROLES_CLAIM=realm_access.roles`, `POSTURE_SCOPE_CLAIM=scope` |
| **Okta / generic OIDC** | **Supported, untested** — same mechanism as Keycloak (standard OIDC + JWKS + claim path), no documented pass yet | unit tests cover the `groups` claim shape | typically `SSO_ROLES_CLAIM=groups` |
| **On-prem Active Directory** | **Via OIDC broker only** — AD speaks Kerberos/LDAP, the gateway speaks OIDC; see the broker chapter below | n/a (documented route) | broker-dependent |

If your IdP is not Entra, budget a half-day POC to validate your claim
shapes against the matrix — and read the Keycloak proof first; it is the
template for what "validated" means here.

## Role and scope claims — the two knobs

IdPs disagree about where roles live. Two env vars resolve that without a
fork (dots walk nested objects; string values split on whitespace/commas):

```bash
# Entra ID (defaults)
SSO_ROLES_CLAIM=roles            # App Roles land in a top-level list
POSTURE_SCOPE_CLAIM=scp          # space-delimited string

# Keycloak
SSO_ROLES_CLAIM=realm_access.roles
POSTURE_SCOPE_CLAIM=scope

# Okta (org authorization server with a groups claim)
SSO_ROLES_CLAIM=groups
```

Fallback when the token carries no roles: `GATEWAY_*_EMAILS` allowlists
(e.g. `GATEWAY_ADMIN_EMAILS`) resolve roles by e-mail. That is a bootstrap
convenience, not the recommended end state — token-carried roles mean your
IdP's joiner/mover/leaver process governs gateway access automatically.

## On-prem Active Directory — the broker route

There is deliberately no LDAP/Kerberos code in the gateway: identity
protocol translation is a solved problem that belongs in an IdP, not in a
governance proxy. Two proven broker shapes:

1. **AD FS** (if you already run it): AD FS is itself an OIDC provider.
   Point `OAUTH2_PROXY_OIDC_ISSUER_URL` and `SSO_JWKS_URL`/`SSO_ISSUER` at
   your AD FS farm, map AD groups to claims in the relying-party trust, and
   set `SSO_ROLES_CLAIM` to the claim name you chose.
2. **Keycloak in front of AD** (no AD FS): Keycloak federates AD via its
   LDAP user storage provider (or Kerberos SSO), your users keep their AD
   passwords, and the gateway sees a plain Keycloak realm — exactly the
   shape the e2e proof exercises (`realm_access.roles`).

Hybrid estates (AD synced to Entra via Entra Connect) usually shortcut all
of this: authenticate against Entra and you inherit the tested path.

## Service-to-service and agent identity

- **API clients**: gateway-issued keys (HMAC-SHA256 at rest, prefix +
  rotation with a 24 h grace window). No IdP dependency — revocation and
  budget live in the gateway.
- **Agents (ADR-0004)**: a calling agent *declares* its URN via
  `X-Agent-Id`; the pair `client_id × agent_urn` becomes **attested** only
  through explicit registration — via the admin API
  (`/v1/admin/agent-registrations`, `gateway_admin` role, every change in
  the config change log) or the break-glass CLI
  (`scripts/register_agent.py`). Mapping URNs to your CMDB/IGA happens on
  the agentspm side of the contract.
- **Posture feed reader**: OIDC client-credentials token verified against
  the same JWKS (audience `POSTURE_AUDIENCE`, scope via
  `POSTURE_SCOPE_CLAIM`), or a static bearer token for bootstrap — the
  static path is deliberately *visible*: every use is logged, so an audit
  can tell attested reads from bootstrap reads.

## Secrets delivery — files, not just env

Every sensitive variable can arrive as a file via the `NAME_FILE`
convention (`SECRET_KEY_FILE=/run/secrets/secret_key` etc.), which is the
docker-secrets / Vault-agent pattern: the value lives in a tmpfs file, not
in `docker inspect` output. An explicit `NAME` always wins over the file
pointer, and a dangling pointer fails the boot loudly — a missing secret is
a deployment error, not something to discover three layers later. Covered:
`SECRET_KEY`, `CONFIG_ENCRYPTION_KEY`, `ADMIN_JWT_SECRET`,
`AUDIT_HMAC_KEY`, `AUDIT_CHECKPOINT_KEY`, `METRICS_TOKEN`,
`POSTURE_READER_TOKEN`, `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`.

With HashiCorp Vault, run the Vault agent sidecar rendering those files
into a shared tmpfs volume; with Azure Key Vault, the CSI driver or a
startup fetch into tmpfs does the same. The gateway does not link against
any vault SDK on purpose — file delivery is the interface every secret
manager already speaks.

## Known limits (roadmap, stated out loud)

- **JWT verification is not uniformly fail-closed.** A bad signature or an
  expired token is rejected (401). A *wrong audience*, an undecodable
  `id_token`, or a JWKS outage instead falls back to the e-mail allow-list
  (`GATEWAY_*_EMAILS`): oauth2-proxy does not reliably forward the `id_token`
  in `auth_request` mode, and failing closed there would lock out the admin
  UI. The blast radius is bounded — those lists are empty by default, so the
  fallback grants only the `gateway_user` role. Narrowing these branches
  (reject on bad audience / JWKS outage) is tracked in ROADMAP.
- Role identity is keyed by **e-mail**, not by the immutable `oid`/`sub` —
  renaming a UPN breaks role continuity. Planned change; tracked in
  ROADMAP.
- No SCIM: client/agent lifecycle is admin-API/CLI driven, not provisioned
  from your IGA.
- RS256 only — matches Entra, Keycloak and Okta defaults; other signature
  algorithms are out of scope until an actual deployment needs one.
