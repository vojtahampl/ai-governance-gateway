"""Projekce toho, co gateway o sobe skutecne vi, do inventare agentspm v0.1.

Co se tu NEDELA a proc (ADR-0004):

* **Zadny `Agent`.** Gateway autentizuje KLIENTY s API klicem, ne agenty. Jedna
  aplikace muze hostit vic agentu a jeden agent muze mit vic klicu, takze mapovani
  `client_id` -> `Agent` by razilo duplikaty a rekonciliace by davala nesmysl.
  Klient se proto promita na `Identity` (ten credential) a `Consumer` (drzitel
  opravneni). Dusledek je zamerny: pravidlo ID-001 u tehle instance SELZE,
  protoze zadny agent nema `runs_as` na jinou nez api-key identitu.
* **Hrany skoro zadne — a je to dusledek, ne opomenuti.** Schema dovoluje `edges`
  jen u `Agent` a `Tool`; `Consumer` ani `Model` je nemaji. Gateway agenta netvori,
  takze jediny jeji doklad o hrane je `Tool.edges.routed_via`. Vazbu klient -> model
  tedy posture z tohohle feedu NEZNA. Prvni verze ji zkusila vlozit do `Consumer.edges`
  a sberac dokumenty spravne zahodil — mereno zivou sondou, ne odhadem.
* `owner`, `team`, `lifecycle` a `publisher` zustavaji NENASTAVENE, aby INV-001
  a INV-002 hlasily `unknown` misto aby prosly na vychozi hodnote.
* **`trust_class`**: `attested` jen tam, kde je gateway sama autoritou (vlastni
  klienti, vlastni registr modelu, ona sama). Nic, co prisло z hlavicky
  pozadavku, se tu neobjevi.
"""
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.posture import urn as urns

SCHEMA_VERSION = "0.1"
COLLECTOR_NAME = "gateway"


def _source(raw_ref: str, collected_at: str, *, trust_class: str = "attested") -> dict[str, Any]:
    return {
        "collector": COLLECTOR_NAME,
        "collected_at": collected_at,
        "raw_ref": raw_ref,
        "trust_class": trust_class,
    }


def enforcement_urn(namespace: str) -> str:
    return urns.build(urns.KIND_ENFORCEMENT, namespace, "llm-gateway")


def model_urn(namespace: str, gateway_model_id: str) -> str:
    return urns.build(urns.KIND_MODEL, namespace, gateway_model_id)


def identity_urn(namespace: str, client_name: str) -> str:
    return urns.build(urns.KIND_IDENTITY, namespace, client_name)


def consumer_urn(namespace: str, client_name: str) -> str:
    return urns.build(urns.KIND_CONSUMER, namespace, client_name)


def tool_urn(namespace: str, server_name: str) -> str:
    return urns.build(urns.KIND_TOOL, namespace, server_name)


async def build_inventory(
    db: AsyncSession, *, namespace: str, version: str, now: datetime | None = None
) -> list[dict[str, Any]]:
    """Posta inventar: EnforcementPoint + Modely + Identity/Consumer + Tools.

    Serazeno podle `id`, aby byl vystup deterministicky — strankovani i ETag
    na tom stoji.
    """
    stamp = (now or datetime.now(timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ")
    docs: list[dict[str, Any]] = []
    ep = enforcement_urn(namespace)

    # --- Gateway sama ---
    docs.append({
        "kind": "EnforcementPoint",
        "id": ep,
        "schema_version": SCHEMA_VERSION,
        "name": "AI governance gateway",
        "type": "llm-gateway",
        "version": version,
        "status": "active",
        "policies_in_force": await _policies_in_force(db),
        "source": _source("gateway/self", stamp),
    })

    # --- Modely z registru modelu ---
    from app.config.model_registry import MODEL_REGISTRY

    registry_regions = await _provider_regions(db)
    for model in MODEL_REGISTRY.values():
        if not model.enabled:
            continue
        docs.append({
            "kind": "Model",
            "id": model_urn(namespace, model.gateway_id),
            "schema_version": SCHEMA_VERSION,
            "name": model.gateway_id,
            "provider": model.provider,
            "deployment": model.provider_model,
            # `region` je NASAZOVACI region (napr. swedencentral). Gateway ho nezna —
            # z registru poskytovatelu vi jen jurisdikci. `null` je proto pravdiva
            # odpoved; vyplnit sem "EU" by znamenalo vydavat jurisdikci za region.
            "region": None,
            # Enum schematu: saas | private | local | null. "self-hosted" v nem NENI
            # (prvni verze ho poslala a sberac dokument spravne zahodil).
            "hosting": "local" if model.provider == "ollama-local" else "saas",
            "data_residency": registry_regions.get(model.provider) or None,
            # Model NEMA ve schematu `edges` — hrana na enforcement point patri
            # agentovi, ktereho gateway netvori (ADR-0004).
            "source": _source(f"model_registry/{model.gateway_id}", stamp),
        })

    # --- Klienti: credential (Identity) + drzitel opravneni (Consumer) ---
    from app.auth.models import Client

    clients = (await db.execute(select(Client).order_by(Client.name))).scalars().all()
    for client in clients:
        # Deaktivovany klient se do inventare NEDAVA. Schema u `Identity` ani
        # `Consumer` zadne pole pro „vypnuto" nema, takze poslat ho znamena tvrdit,
        # ze je aktivni — a posture by pak vykazovala entitlementy, ktere uz
        # neexistuji. Doloženo zivym behem: deaktivovany smoke-test klient se
        # objevil jako Consumer i Identity a vyrobil dve zjisteni ID-003/ID-004.
        if not client.active:
            continue
        allowed = await _allowed_models(db, client.policy_id)
        cons = consumer_urn(namespace, client.name)
        ident = identity_urn(namespace, client.name)
        docs.append({
            "kind": "Identity",
            "id": ident,
            "schema_version": SCHEMA_VERSION,
            "name": client.name,
            # `api-key` je ten dulezity detail: ID-001 ma na nem selhat, kdyby na
            # tuhle identitu nekdy ukazoval `runs_as` nejakeho agenta.
            "type": "api-key",
            "auth_method": "api-key",
            "credential_type": "secret",
            # `enabled` ve schematu NENI; stav klienta se do inventare nepropisuje,
            # protoze by to byl nedeklarovany atribut (schema ma additionalProperties: false).
            "source": _source(f"clients/{client.key_prefix}", stamp),
        })
        # POZOR: `Consumer` ve schematu `edges` NEMA. Hrany `runs_as`, `routed_via`
        # a `uses_model` nese `Agent` — a ten se tady zamerne netvori (ADR-0004).
        # Dusledkem je, ze gateway dnes nevydava zadnou hranu krome `Tool.edges`:
        # vazbu klient -> model tedy posture z tohohle feedu nezna. Je to pravdivy
        # stav, ne mezera k zalepeni jinym kindem.
        _ = (ident, allowed)  # drzeno zamerne: viz komentar vyse
        docs.append({
            "kind": "Consumer",
            "id": cons,
            "schema_version": SCHEMA_VERSION,
            "name": client.name,
            "type": "service",
            "source": _source(f"clients/{client.key_prefix}", stamp),
        })

    # --- MCP servery jako Tool ---
    try:
        from app.mcp.models import McpServer

        servers = (
            await db.execute(select(McpServer).order_by(McpServer.name))
        ).scalars().all()
    except Exception:  # pragma: no cover — tabulka MCP nemusi existovat
        servers = []
    for server in servers:
        if not getattr(server, "enabled", True):
            continue
        docs.append({
            "kind": "Tool",
            "id": tool_urn(namespace, server.name),
            "schema_version": SCHEMA_VERSION,
            "name": server.name,
            "type": "mcp",
            "endpoint": server.url,
            "edges": {"routed_via": ep},
            "source": _source(f"mcp_servers/{server.name}", stamp),
        })

    docs.sort(key=lambda doc: str(doc["id"]))
    return docs


async def _provider_regions(db: AsyncSession) -> dict[str, str]:
    from sqlalchemy import text

    try:
        rows = (await db.execute(
            text("select provider_key, data_region from provider_registry")
        )).all()
    except Exception:  # pragma: no cover
        return {}
    return {row[0]: row[1] for row in rows}


async def _allowed_models(db: AsyncSession, policy_id: Any) -> list[str]:
    from sqlalchemy import text

    try:
        row = (await db.execute(
            text("select allowed_models from policies where id = :pid"),
            {"pid": policy_id},
        )).first()
    except Exception:  # pragma: no cover
        return []
    if not row or not row[0]:
        return []
    return [str(m) for m in row[0]]


async def _policies_in_force(db: AsyncSession) -> list[str]:
    """Co gateway skutecne vynucuje — ne co umi.

    Vykazuje se jen to, co je zapnute: pocet aktivnich DLP pravidel a zapnuty
    auditni retezec. Seznam "umime DLP, umime audit" by byl marketing, ne mereni.
    """
    from sqlalchemy import text

    policies: list[str] = []
    try:
        count = (await db.execute(
            text("select count(*) from dlp_rules where enabled")
        )).scalar_one()
        if count:
            policies.append(f"dlp:{count}-rules")
    except Exception:  # pragma: no cover
        pass
    from app.config.settings import get_settings

    if get_settings().audit_chain_required:
        policies.append("audit-chain-required")
    return policies
