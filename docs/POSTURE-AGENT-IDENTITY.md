# Declared agent identity (`X-Agent-Id`) — what gets recorded and what covers it

Companion note to **ADR-0004** in the agentspm repository.

## Three states that must stay distinguishable

| Header | What happens | Why |
|---|---|---|
| **absent** | `agent_id: null` on the posture event | The contract allows it; the consumer reads it as **unattributed routing** (EGRESS-001). Not an error. |
| **present but invalid URN** | **400**, the request is not executed | The header is optional. Whoever sends it, sends it correctly. Silently dropping it would mean the caller believes their traffic is labeled when it is not. |
| **present and valid** | written to `agent_declarations`, the event carries it | A declaration, not an identity. |

`attested` applies only when the pair `client_id × agent_urn` exists in
`agent_registrations` — created via the admin API
(`/v1/admin/agent-registrations`, `gateway_admin` role, every change in the
config change log) or the break-glass CLI (`scripts/register_agent.py`).
Otherwise the declaration stays `declared` — recorded, untrusted. Only
**registered** URNs ever reach the signed `/posture/agents` list;
declarations never do.

## Where it is NOT, and why: the audit canonical

`agent_declarations` **does not enter the audit canonical**
(`app/audit/chain.py`). That was a choice, not an omission:

* The canonical is a **positional field list** over a fixed set of fields.
  Adding a field = a new chain version.
* `app/audit/service.py` links `prev_hash` only across records of the
  **same version**, documented as intent: a new-version segment starts from
  genesis and the boundary is held by an **anchor** (`audit_chain_anchors`).
* At the time of the decision there were **zero anchors**. A bump to v3
  would therefore (a) have moved 60+ already-verified v2 records into
  "unverifiable" (`verify_chain` filters on the current version) and
  (b) given the new segment an **unprovable start**
  (`chain_start_provable: false`).

Adding one field would have **worsened the provability of the audit**. The
declaration is therefore covered by the **posture chain** instead: the
`record_hash` of a posture event is computed over a projection that
INCLUDES `agent_id`, so whoever later rewrites a row in
`agent_declarations` changes the hash of every subsequent event and the
consumer rejects the batch as a diverged tail (`detect_tail_truncation` +
`verify_event_chain`). Pinned by the test
`test_deklarace_meni_hash_udalosti`.

**This is a weaker guarantee than the audit canonical** — the tamper
evidence lives at the consumer (its stored `events_tail_hash`), not inside
the gateway.

## The cost of the stronger variant (if it is ever chosen)

1. `CHAIN_VERSION = 3` and `V3_FIELDS = V2_FIELDS + ("agent_id",)`;
   `canonical_record` must select the field set **by the record's version**,
   not by the current constant.
2. `verify_chain` must verify **mixed-version** records (today it filters
   `hash_version == CHAIN_VERSION` and counts everything lower as
   unverifiable).
3. `checkpoint.py` has three queries with the same filter — same change.
4. Decide the boundary: either an **anchor** on the last v2 hash (keeping
   `chain_start_provable`), or linking v3 onto the v2 hash — which changes
   the "segment per version" rule (that is an ADR change, not an
   implementation detail).
5. Migration: an `audit_records.agent_id` column.

Point 4 is a decision, not work — which is why this is written down here
instead of having been done silently.
