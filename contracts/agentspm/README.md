# Vendored posture-feed contract (agentspm v0.2)

**The contract is owned by agentspm, not by this repository** (ADR-0002).
What lives here is a **pinned copy**, so the implementation can be verified
against exactly what was tested — not against whatever the upstream happens
to say today.

* `v0.2/openapi.yaml` — copy of `agentspm/contracts/gateway/v0.2/openapi.yaml`
* `v0.2/openapi.yaml.sha256` — content pin; enforced by `tests/test_posture_contract.py`
* `v0.2/agentspm.schema.json` (+ `.sha256`) — the authoritative per-kind
  field schema (the OpenAPI spec pins only the invariant spine)

## When the contract changes

1. Copy the new version from agentspm (including its `contracts/CHANGELOG.md`).
2. Rewrite the pin: `sha256sum contracts/agentspm/v0.2/openapi.yaml | awk '{print $1}' > contracts/agentspm/v0.2/openapi.yaml.sha256`
3. Run `./scripts/run-tests.sh tests/test_posture_contract.py` — the tests
   show what the implementation has to catch up on.

The pin is **never** rewritten just to make a test green. A conflict with
the contract is a finding.

## Acknowledged implementation deviations

| Deviation | Why | Status |
|---|---|---|
| `POSTURE_READER_TOKEN` as an alternative to OIDC client-credentials | the attested path requires an IdP app registration; without one the feed would be untestable. Every static-token use is logged — bootstrap reads stay visible | documented, off unless set |
| `agent_id` on events is the caller-DECLARED URN — sent even for unregistered pairs (`null` only when no `X-Agent-Id` header was declared) | the gateway NEVER derives the URN from `client_id` or `use_case`, and does not blank it for unregistered pairs; registration state is carried separately by the new optional `attested` field (contract 0.2.0, being introduced in a concurrent change) | deliberate; `attested` lands with contract 0.2.0 |
| event chain computed at READ time | cheaper than a DB column at current volume; the `MAX_EVENTS` cap is explicit | belongs in the write path at larger volume |

Historical note: an earlier deviation — "`agents: []` because the
`client_id × agent_urn` registration does not exist" — is **resolved**:
registrations exist (admin API `/v1/admin/agent-registrations` with RBAC
and config-change audit, plus a break-glass CLI), and registered pairs are
attested in the signed `/posture/agents` list per ADR-0004.
