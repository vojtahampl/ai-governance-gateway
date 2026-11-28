"""Projekce auditnich zaznamu do posture udalosti (OCSF-style) s vlastnim retezcem.

**Dva retezce, ne jeden.** Auditni zaznam uz ma `record_hash`/`prev_hash`, ale ty
jsou pocitane nad kanonikalem AUDITU. Kontrakt agentspm vyzaduje hash nad
kanonikalem POSTURE UDALOSTI (`sha256(prev_hash || canonical_json(body))`).
Posilat auditni hash by znamenalo, ze si ho spotrebitel prepocita jinak a celou
davku odmitne — a mel by pravdu, protoze nerozpozna "jiny zpusob hashovani" od
"prepsana historie".

Retezec se proto pocita **pri cteni** z dokumentovane genesis konstanty pres
celou serazenou historii. Je to O(n) na pozadavek; pri dnesnim objemu (desitky
zaznamu) je to levnejsi nez dalsi sloupec v DB, ktery by se musel dopocitavat
migraci a drzet synchronni se zapisem. **Strop je explicitni** (`MAX_EVENTS`):
az bude objem vetsi, patri hash do zapisove cesty — ne vetsi strop.

`agent_id` se bere z toho, co volajici DEKLAROVAL hlavickou `X-Agent-Id`
(tabulka `agent_declarations`, vazba pres `request_id`). ADR-0004: nikdy se
neodvozuje z `client_id` ani z `use_case`. Kdyz deklarace neni, je `null` jedina
pravdiva hodnota a kontrakt ji vyslovne povoluje — spotrebitel ji cte jako
neverejne routovani (EGRESS-001).
"""
import logging
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.audit.models import AuditRecord
from app.posture.canonical import EVENT_CHAIN_GENESIS, compute_record_hash
from app.posture.inventory import enforcement_urn, model_urn, tool_urn

logger = logging.getLogger(__name__)

#: OCSF trida/kategorie, shodne s tim, co cte referencni spotrebitel.
CLASS_UID = 6003
CATEGORY_UID = 6

#: Strop jednoho ctenim prepocitaneho retezce. Vyssi objem patri do zapisove cesty.
MAX_EVENTS = 20000

#: Verze projekce zaznamu do udalosti. Kazda zmena tvaru tela udalosti zmeni
#: VSECHNY record_hashe (retezec se pocita pri cteni), coz konzument se stavem
#: nerozezna od prepsane historie. Verze je proto soucasti chain epochy
#: (X-Posture-Chain-Epoch) a MUSI se zvednout pri kazde zmene projekce.
PROJECTION_VERSION = 2

#: Stavy, ktere znamenaji odmitnuti. Zamerne vycet, ne "vse krome success":
#: chyba provideru neni rozhodnuti gateway.
_DENY_STATUSES = frozenset({
    "auth_failure", "forbidden", "rate_limited", "invalid_request",
    "security_block", "dlp_block", "dlp_block_stream", "containment_block",
    "output_blocked", "mcp_denied", "mcp_unreachable",
})


def _activity(record: AuditRecord) -> str:
    if getattr(record, "mcp_tool_name", None):
        return "tool_invocation"
    if record.model_requested:
        return "model_invocation"
    return "route"


def _decision(record: AuditRecord) -> str:
    if record.status in _DENY_STATUSES:
        return "deny"
    if record.http_status and record.http_status >= 400:
        return "deny"
    return "allow"


def project_event(
    record: AuditRecord,
    *,
    namespace: str,
    agent_id: str | None = None,
    attested: bool = False,
    mcp_server_names: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Jeden auditni zaznam -> telo posture udalosti (bez hashu).

    Poradi klicu nehraje roli (kanonikal tridí), ale sada klicu ano: kontrakt ma
    `additionalProperties: false`, takze nic navic se posilat nesmi.
    """
    activity = _activity(record)
    model_id = (
        model_urn(namespace, record.model_requested)
        if activity == "model_invocation" and record.model_requested
        else None
    )
    # Tool URN z NAZVU serveru, shodne s inventarem (inventory.py pouziva
    # server.name) — jinak se events a inventory nikdy nepotkaji na stejnem
    # URN. U smazaneho serveru zbyva jen id; to je prizname nejoinovatelne.
    server_key = (
        str(record.mcp_server_id)
        if getattr(record, "mcp_server_id", None)
        else None
    )
    tool_id = (
        tool_urn(namespace, (mcp_server_names or {}).get(server_key, server_key))
        if activity == "tool_invocation" and server_key
        else None
    )
    timestamp = record.timestamp
    if timestamp.tzinfo is None:  # pragma: no cover — DB vraci aware hodnoty
        timestamp = timestamp.replace(tzinfo=timezone.utc)
    return {
        "time": timestamp.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "class_uid": CLASS_UID,
        "category_uid": CATEGORY_UID,
        "activity_name": activity,
        # ADR-0004: jen to, co volajici deklaroval. Nikdy odvozene z client_id
        # ani z use_case.
        "agent_id": agent_id,
        # Kontrakt 0.2.0: attested=true JEN kdyz byl par client x URN
        # registrovan v okamziku deklarace. Samotne agent_id je tvrzeni
        # volajiciho; konzument z nej bez attested nesmi delat duveru.
        "attested": bool(agent_id) and attested,
        "model_id": model_id,
        "tool_id": tool_id,
        "enforcement_id": enforcement_urn(namespace),
        "decision": _decision(record),
    }


async def build_event_stream(
    db: AsyncSession, *, namespace: str, since: datetime | None
) -> tuple[list[dict[str, Any]], bool]:
    """Zretezene udalosti pozdejsi nez `since`.

    Retezec se pocita od genesis pres VSECHNY zaznamy, aby `prev_hash` prvni
    vracene udalosti navazoval na hash posledni udalosti PRED riznutim — presne
    to spotrebitel kontroluje jako ochranu proti odriznutemu konci.
    """
    records = (await db.execute(
        select(AuditRecord)
        .order_by(AuditRecord.timestamp.asc(), AuditRecord.id.asc())
        .limit(MAX_EVENTS)
    )).scalars().all()
    # Plne okno = feedu mozna chybi novejsi udalosti (LIMIT bere nejstarsi).
    # Konzument to MUSI videt (X-Posture-Events-Truncated) — zdrave vypadajici
    # oriznuty feed by jinak cetl jako kompletni.
    truncated = len(records) >= MAX_EVENTS

    declarations = await _declared_agents(db)
    server_names = await _mcp_server_names(db)

    cutoff = since.astimezone(timezone.utc) if since and since.tzinfo else since
    out: list[dict[str, Any]] = []
    prev = EVENT_CHAIN_GENESIS
    for record in records:
        declared = declarations.get(str(record.request_id))
        event = project_event(
            record,
            namespace=namespace,
            agent_id=declared[0] if declared else None,
            attested=declared[1] if declared else False,
            mcp_server_names=server_names,
        )
        event["prev_hash"] = prev
        event["record_hash"] = compute_record_hash(prev, event)
        prev = event["record_hash"]
        if cutoff is not None:
            stamp = datetime.strptime(event["time"], "%Y-%m-%dT%H:%M:%SZ").replace(
                tzinfo=timezone.utc
            )
            if stamp <= cutoff:
                continue
        out.append(event)
    return out, truncated


async def _mcp_server_names(db: AsyncSession) -> dict[str, str]:
    """`mcp_servers.id` (string) -> name, pro Tool URN shodne s inventarem.

    Nedosazitelna tabulka neni duvod si jmena vymyslet: vrati se prazdno
    a Tool URN degraduje na id (prizname nejoinovatelne, nikdy spatne).
    """
    from sqlalchemy import text

    try:
        rows = (await db.execute(text("select id, name from mcp_servers"))).all()
    except Exception:  # pragma: no cover — tabulka muze chybet pred migraci
        logger.warning("mcp_servers nelze cist — Tool URN degraduje na id", exc_info=True)
        return {}
    return {str(row[0]): str(row[1]) for row in rows}


async def _declared_agents(db: AsyncSession) -> dict[str, tuple[str, bool]]:
    """`request_id` -> (deklarovane URN agenta, attested v okamziku deklarace).

    Jednim dotazem, ne per zaznam: retezec se pocita pres celou historii, takze
    dotaz na kazdy zaznam by z toho udelal N+1 na verejne ctene ceste.
    Nedosazitelna tabulka neni duvod vydat vymyslenou hodnotu — vrati se prazdno
    a udalosti budou mit `agent_id: null`, coz je pravdive "nevime".
    """
    from sqlalchemy import text

    try:
        rows = (await db.execute(
            text("select request_id, agent_urn, attested from agent_declarations")
        )).all()
    except Exception:  # pragma: no cover — tabulka muze chybet pred migraci
        logger.warning("agent_declarations nelze cist — agent_id bude null", exc_info=True)
        return {}
    return {str(row[0]): (str(row[1]), bool(row[2])) for row in rows}


POSTURE_CHAIN_EPOCH_KEY = "posture.chain_epoch"


async def bump_posture_chain_epoch(db: AsyncSession, *, reason: str) -> None:
    """Increment the read-time posture chain epoch so stateful consumers
    re-anchor instead of reading a legitimately-rebuilt chain as tampering.

    Called whenever something changes the bytes the chain is computed over but
    is NOT a tampering event: retention purge, and — because the event stream
    derives `tool_id` from the CURRENT MCP server name (audit X1) — renaming or
    deleting an MCP server. The consumer sees an epoch change and re-anchors
    from genesis with a warning, never a false "tail truncation".
    """
    from sqlalchemy import text

    try:
        await db.execute(
            text(
                "insert into system_config (key, value) "
                "values (:k, to_jsonb(cast('1' as text))) "
                "on conflict (key) do update set value = "
                "to_jsonb(cast(cast(trim(both '\"' from system_config.value::text) "
                "as integer) + 1 as text))"
            ),
            {"k": POSTURE_CHAIN_EPOCH_KEY},
        )
        await db.commit()
        logger.info("Posture chain epoch bumped (%s)", reason)
    except Exception:
        await db.rollback()
        logger.critical(
            "POSTURE CHAIN EPOCH BUMP FAILED (%s) — posture consumers with "
            "stored state will read the rebuilt chain as tampering",
            reason, exc_info=True,
        )
