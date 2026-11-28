"""Posture feedy proti VENDOROVANEMU kontraktu agentspm v0.2 (ADR-0002/0004).

Kontrakt vlastni agentspm; tady lezi pinnutá kopie. Testy delaji tri veci:

1. **Pin** — kopie kontraktu se nezmenila pod rukama. Bez toho by "implementace
   odpovida kontraktu" znamenalo "odpovida tomu, co jsme si sem zkopirovali".
2. **Tvar** — co endpointy vraci, odpovida schematum z kontraktu (vzory URN,
   povinna pole, `additionalProperties: false` u udalosti).
3. **Retezec** — `record_hash` se prepocitava TIMTEZ postupem jako u spotrebitele.
   Kdyby se serializace rozesla o jediny znak, spotrebitel odmitne celou davku —
   a mel by pravdu, protoze nerozpozna jinou serializaci od prepsane historie.
"""
import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path

import pytest

from app.posture.canonical import (
    EVENT_CHAIN_GENESIS,
    canonical_json,
    compute_record_hash,
    content_hash,
)
from app.posture.events import CLASS_UID, project_event
from app.posture.inventory import build_inventory
from app.posture.urn import URN_PATTERN, build, slug

REPO = Path(__file__).resolve().parents[1]
CONTRACT = REPO / "contracts" / "agentspm" / "v0.2" / "openapi.yaml"
PIN = REPO / "contracts" / "agentspm" / "v0.2" / "openapi.yaml.sha256"


def test_vendorovany_kontrakt_odpovida_pinu():
    """Pin se neprepisuje proto, aby test zezelenal — rozpor je nalez."""
    actual = hashlib.sha256(CONTRACT.read_bytes()).hexdigest()
    assert actual == PIN.read_text(encoding="utf-8").strip(), (
        "vendorovana kopie kontraktu se neshoduje s pinem; viz contracts/agentspm/README.md"
    )


def test_genesis_konstanta_je_shodna_se_spotrebitelem():
    """Hodnota z `agentspm.gwverify.EVENT_CHAIN_GENESIS`, dopocitana nezavisle."""
    expected = hashlib.sha256(b"agentspm:gateway:events:genesis").hexdigest()
    assert EVENT_CHAIN_GENESIS == expected


def test_kanonikal_je_setrideny_kompaktni_a_bez_escapovani():
    assert canonical_json({"b": 1, "a": "č"}) == '{"a":"č","b":1}'


def test_record_hash_se_pocita_pres_telo_bez_hashovych_poli():
    event = {"time": "2026-10-27T10:00:00Z", "decision": "allow"}
    expected = hashlib.sha256(
        (EVENT_CHAIN_GENESIS + '{"decision":"allow","time":"2026-10-27T10:00:00Z"}')
        .encode("utf-8")
    ).hexdigest()
    assert compute_record_hash(EVENT_CHAIN_GENESIS, event) == expected
    # Hashova pole se do hashe nesmi pocitat, jinak by hash nikdy nesel overit.
    with_hashes = {**event, "prev_hash": EVENT_CHAIN_GENESIS, "record_hash": "x" * 64}
    assert compute_record_hash(EVENT_CHAIN_GENESIS, with_hashes) == expected


def test_content_hash_ignoruje_casove_znacky():
    """Jinak by se snapshot hash menil pri kazdem sberu nezmeneneho grafu."""
    a = {"id": "x", "source": {"collected_at": "2026-01-01T00:00:00Z"}}
    b = {"id": "x", "source": {"collected_at": "2026-12-31T23:59:59Z"}}
    assert content_hash(a) == content_hash(b)


# ---------------------------------------------------------------------------
# URN
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "jmeno",
    ["Admin UI", "qwen2.5:1.5b", "Vojta API tes", "x" * 80, "ČEŠTINA s mezerou"],
)
def test_urn_z_provozniho_jmena_vyhovi_vzoru_ze_schematu(jmeno):
    urn = build("identity", "gateway", jmeno)
    assert URN_PATTERN.match(urn), urn


def test_slug_je_deterministicky():
    """URN je rekonciliacni klic: dva prevody tehoz jmena musi dat totez."""
    assert slug("Admin UI") == slug("Admin UI")
    assert slug("qwen2.5:1.5b") == "qwen2.5-1.5b"


def test_namespace_se_normalizuje_na_povoleny_tvar():
    assert build("model", "Gateway_PROD", "gpt-4o").startswith("agentspm:model:gateway-prod:")


# ---------------------------------------------------------------------------
# Tvar udalosti proti kontraktu
# ---------------------------------------------------------------------------

_EVENT_REQUIRED = {
    "time", "class_uid", "category_uid", "activity_name", "record_hash", "prev_hash"
}
_EVENT_ALLOWED = _EVENT_REQUIRED | {
    "agent_id", "attested", "model_id", "tool_id", "enforcement_id", "decision"
}


class _FakeRecord:
    def __init__(self, **kwargs):
        self.timestamp = kwargs.get("timestamp", datetime(2026, 10, 27, 10, tzinfo=timezone.utc))
        self.status = kwargs.get("status", "success")
        self.http_status = kwargs.get("http_status", 200)
        self.model_requested = kwargs.get("model_requested", "gpt-4o")
        self.mcp_tool_name = kwargs.get("mcp_tool_name")
        self.mcp_server_id = kwargs.get("mcp_server_id")


def test_projekce_udalosti_nema_zadne_pole_nad_kontrakt():
    """Kontrakt ma `additionalProperties: false` — pole navic davku zneplatni."""
    event = project_event(_FakeRecord(), namespace="gateway")
    assert set(event) <= _EVENT_ALLOWED
    assert _EVENT_REQUIRED - {"record_hash", "prev_hash"} <= set(event)
    assert event["class_uid"] == CLASS_UID
    assert re.match(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$", event["time"])


def test_attested_je_false_bez_deklarace_i_bez_registrace():
    """Kontrakt 0.2.0: `attested` nikdy netvrdi vic, nez gateway zmerila.

    Bez agent_id je attested false i kdyby volajici flag podstrcil; deklarace
    bez registrace zustava false — jinak by konzument z hlavicky volajiciho
    odvodil attested provenienci (nalez Z2 auditu 2026-11-28).
    """
    bez_deklarace = project_event(_FakeRecord(), namespace="g", attested=True)
    assert bez_deklarace["agent_id"] is None
    assert bez_deklarace["attested"] is False

    deklarovane = project_event(
        _FakeRecord(), namespace="g",
        agent_id="agentspm:agent:g:writer", attested=False,
    )
    assert deklarovane["attested"] is False

    registrovane = project_event(
        _FakeRecord(), namespace="g",
        agent_id="agentspm:agent:g:writer", attested=True,
    )
    assert registrovane["attested"] is True


def test_tool_urn_z_nazvu_serveru_shodne_s_inventarem():
    """Events a inventory se MUSI potkat na stejnem Tool URN (nalez N5).

    Inventar emituje `tool_urn(name)`; udalost proto mapuje `mcp_server_id`
    na jmeno. Smazany server degraduje na id — prizname nejoinovatelne.
    """
    record = _FakeRecord(
        model_requested=None, mcp_tool_name="lookup",
        mcp_server_id="11111111-2222-3333-4444-555555555555",
    )
    mapped = project_event(
        record, namespace="g",
        mcp_server_names={"11111111-2222-3333-4444-555555555555": "servicenow"},
    )
    assert mapped["tool_id"] == "agentspm:tool:g:servicenow"

    unmapped = project_event(record, namespace="g")
    assert unmapped["tool_id"] == (
        "agentspm:tool:g:11111111-2222-3333-4444-555555555555"
    )


def test_etag_ignoruje_casove_znacky():
    """Stejna sada dokumentu = stejny ETag (nalez N4, zmereno 2026-11-28).

    `collected_at` se razitkuje pri kazdem requestu; kdyby vstupoval do
    ETagu, 304 by na zive instanci nikdy nenastalo a kazdy sber by byl
    full re-ingest.
    """
    from app.api.v1.posture import _etag

    doc = {"id": "agentspm:tool:g:x", "source": {"collected_at": "2026-11-28T10:00:00Z"}}
    later = {"id": "agentspm:tool:g:x", "source": {"collected_at": "2026-11-28T10:00:01Z"}}
    assert _etag({"items": [doc], "next_cursor": None}) == _etag(
        {"items": [later], "next_cursor": None}
    )
    jiny_obsah = {"id": "agentspm:tool:g:y", "source": {"collected_at": "2026-11-28T10:00:00Z"}}
    assert _etag({"items": [doc], "next_cursor": None}) != _etag(
        {"items": [jiny_obsah], "next_cursor": None}
    )


def test_agent_id_je_vzdy_null():
    """ADR-0004: URN agenta se NIKDY neodvozuje z klienta ani use_case."""
    event = project_event(_FakeRecord(), namespace="gateway")
    assert event["agent_id"] is None


def test_odmitnuti_je_deny_a_uspech_allow():
    assert project_event(_FakeRecord(status="success"), namespace="g")["decision"] == "allow"
    assert project_event(
        _FakeRecord(status="dlp_block", http_status=400), namespace="g"
    )["decision"] == "deny"
    # Porucha provideru NENI rozhodnuti gateway, ale 5xx je stejne odmitnuta cesta.
    assert project_event(
        _FakeRecord(status="provider_error", http_status=502), namespace="g"
    )["decision"] == "deny"


def test_volani_nastroje_se_pozna_podle_mcp_pole():
    event = project_event(
        _FakeRecord(mcp_tool_name="create_incident", mcp_server_id="servicenow"),
        namespace="gateway",
    )
    assert event["activity_name"] == "tool_invocation"
    assert event["model_id"] is None
    assert URN_PATTERN.match(str(event["tool_id"]))


# ---------------------------------------------------------------------------
# Inventar proti kontraktu
# ---------------------------------------------------------------------------

_ASSET_KINDS = {
    "Agent", "Model", "Tool", "Skill", "DataStore", "Identity", "Consumer",
    "EnforcementPoint",
}


class _FakeResult:
    def __init__(self, rows):
        self._rows = rows

    def scalars(self):
        return self

    def all(self):
        return self._rows

    def first(self):
        return self._rows[0] if self._rows else None

    def scalar_one(self):
        return self._rows[0][0] if self._rows else 0


class _FakeDb:
    """DB bez databaze: inventar se sklada z registru modelu a dvou dotazu."""

    def __init__(self, clients=(), regions=(), policies=None):
        self._clients = list(clients)
        self._regions = list(regions)
        self._policies = policies or {}

    async def execute(self, statement, params=None):
        text = str(statement)
        # Rozlisovat podle tabulky, ne "co zbylo": prvni verze tohohle faku
        # vracela klienty i na dotaz do `mcp_servers` a testy padaly na tom,
        # ze se klient tvari jako MCP server.
        if "provider_registry" in text:
            return _FakeResult(self._regions)
        if "allowed_models" in text:
            pid = (params or {}).get("pid")
            return _FakeResult([(self._policies.get(pid, []),)])
        if "dlp_rules" in text:
            return _FakeResult([(12,)])
        if "mcp_servers" in text:
            return _FakeResult([])
        if "clients" in text:
            return _FakeResult(self._clients)
        raise AssertionError(f"neocekavany dotaz v testu: {text[:80]}")


class _FakeClient:
    def __init__(self, name, prefix, policy_id="p1", active=True):
        self.name = name
        self.key_prefix = prefix
        self.policy_id = policy_id
        self.active = active


@pytest.mark.asyncio
async def test_inventar_nikdy_neobsahuje_agenta():
    """ADR-0004, bod 1: klient gateway NENI agent. Tohle je ta hranice."""
    db = _FakeDb(clients=[_FakeClient("Admin UI", "gw-ad")], policies={"p1": ["gpt-4o"]})
    docs = await build_inventory(db, namespace="gateway", version="test")
    assert docs, "inventar je prazdny"
    assert all(doc["kind"] != "Agent" for doc in docs)


@pytest.mark.asyncio
async def test_inventar_ma_povinna_pole_a_platna_urn():
    db = _FakeDb(clients=[_FakeClient("Admin UI", "gw-ad")], policies={"p1": ["gpt-4o"]})
    docs = await build_inventory(db, namespace="gateway", version="test")
    for doc in docs:
        assert doc["kind"] in _ASSET_KINDS
        assert doc["schema_version"] == "0.1"
        assert URN_PATTERN.match(doc["id"]), doc["id"]
        source = doc["source"]
        assert source["collector"] == "gateway"
        assert source["raw_ref"]
        assert source["trust_class"] in ("attested", "declared")
        # raw_ref je ukazatel do zdroje, NIKDY payload (kontrakt to rika vyslovne).
        assert len(source["raw_ref"]) < 200


@pytest.mark.asyncio
async def test_klient_se_promita_na_identity_s_typem_api_key():
    """Aby ID-001 na te identite selhalo, kdyby na ni nekdy ukazoval runs_as."""
    db = _FakeDb(clients=[_FakeClient("Admin UI", "gw-ad")], policies={"p1": []})
    docs = await build_inventory(db, namespace="gateway", version="test")
    identities = [d for d in docs if d["kind"] == "Identity"]
    assert identities and all(d["type"] == "api-key" for d in identities)


@pytest.mark.asyncio
async def test_inventar_nevyplnuje_owner_team_ani_lifecycle():
    """ADR-0004, bod 6: INV-001/INV-002 maji hlasit `unknown`, ne projit na defaultu."""
    db = _FakeDb(clients=[_FakeClient("Admin UI", "gw-ad")], policies={"p1": []})
    docs = await build_inventory(db, namespace="gateway", version="test")
    for doc in docs:
        assert "owner" not in doc
        assert "team" not in doc
        assert "lifecycle" not in doc


@pytest.mark.asyncio
async def test_inventar_je_serazeny_deterministicky():
    """Strankovani i ETag stoji na stabilnim poradi."""
    db = _FakeDb(
        clients=[_FakeClient("B klient", "gw-b"), _FakeClient("A klient", "gw-a")],
        policies={"p1": []},
    )
    first = await build_inventory(db, namespace="gateway", version="test")
    second = await build_inventory(db, namespace="gateway", version="test")
    assert [d["id"] for d in first] == sorted(d["id"] for d in first)
    assert [d["id"] for d in first] == [d["id"] for d in second]


def test_kontrakt_deklaruje_prave_tri_cesty():
    """Kdyby agentspm pridal ctvrtou, tenhle test to pripomene."""
    text = CONTRACT.read_text(encoding="utf-8")
    paths = re.findall(r"^  (/[\w/-]+):", text, re.M)
    assert paths == ["/posture/inventory", "/posture/events", "/posture/agents"]


def test_json_dump_v_kanonikalu_neobsahuje_mezery():
    """Jedina mezera navic = jiny hash = odmitnuta davka."""
    assert " " not in canonical_json({"a": 1, "b": [1, 2]})
    assert json.loads(canonical_json({"a": 1})) == {"a": 1}


# ---------------------------------------------------------------------------
# Inventar proti AUTORITATIVNIMU schematu assetu (ne jen proti OpenAPI obalce)
# ---------------------------------------------------------------------------
#
# Tohle je ta kontrola, ktera 27. 10. 2026 chybela: OpenAPI kontrakt pinuje jen
# "invariant spine" (id, kind, schema_version, source), kdezto skutecnou sadu poli
# pro kazdy kind urcuje `agentspm.schema.json` s `additionalProperties: false`.
# Prvni verze projekce poslala u Modelu `edges` a `hosting: "self-hosted"` a
# u Consumera `edges` — a ziva sonda ukazala, ze sberac ZAHODIL 23 z 25 dokumentu.
# Zadny test v tomhle repu to tehdy najit nemohl.

ASSET_SCHEMA = REPO / "contracts" / "agentspm" / "v0.2" / "agentspm.schema.json"
ASSET_SCHEMA_PIN = ASSET_SCHEMA.with_suffix(".json.sha256")


def _schema_defs() -> dict:
    return json.loads(ASSET_SCHEMA.read_text(encoding="utf-8"))["$defs"]


def test_vendorovane_schema_assetu_odpovida_pinu():
    actual = hashlib.sha256(ASSET_SCHEMA.read_bytes()).hexdigest()
    assert actual == ASSET_SCHEMA_PIN.read_text(encoding="utf-8").strip()


def _check_against_schema(doc: dict, defs: dict) -> list[str]:
    """Overi tri veci, na kterych projekce realne spadla: povolena pole, povinna pole, enumy."""
    problems: list[str] = []
    kind_def = defs.get(doc["kind"])
    if kind_def is None:
        return [f"neznamy kind {doc['kind']!r}"]

    allowed = set(kind_def.get("properties", {}))
    extra = {
        key for key in doc
        if key not in allowed and not re.match(r"^x-[a-z0-9][a-z0-9-]*$", key)
    }
    if extra:
        problems.append(f"{doc['kind']}: pole mimo schema {sorted(extra)}")

    missing = [key for key in kind_def.get("required", []) if key not in doc]
    if missing:
        problems.append(f"{doc['kind']}: chybi povinne {missing}")

    for key, spec in kind_def.get("properties", {}).items():
        if key not in doc:
            continue
        enum = spec.get("enum")
        if enum is not None and doc[key] not in enum:
            problems.append(f"{doc['kind']}.{key}: {doc[key]!r} neni v {enum}")
    return problems


@pytest.mark.asyncio
async def test_kazdy_dokument_vyhovi_autoritativnimu_schematu():
    defs = _schema_defs()
    db = _FakeDb(
        clients=[_FakeClient("Admin UI", "gw-ad"), _FakeClient("qwen2.5:1.5b", "gw-q")],
        regions=[("openai", "US"), ("ollama-local", "EU")],
        policies={"p1": ["gpt-4o", "gpt-4o-mini"]},
    )
    docs = await build_inventory(db, namespace="gateway", version="test")
    problems: list[str] = []
    for doc in docs:
        problems.extend(_check_against_schema(doc, defs))
    assert problems == [], "; ".join(problems)


@pytest.mark.asyncio
async def test_model_nema_edges_a_hosting_je_z_enumu():
    """Dve konkretni vady, ktere ziva sonda nasla."""
    db = _FakeDb(regions=[("ollama-local", "EU")])
    docs = await build_inventory(db, namespace="gateway", version="test")
    models = [d for d in docs if d["kind"] == "Model"]
    assert models
    for model in models:
        assert "edges" not in model
        assert model["hosting"] in ("saas", "private", "local", None)
        assert "region" in model  # povinne podle schematu


@pytest.mark.asyncio
async def test_consumer_neposila_edges():
    """Schema je u `Consumer` nema; hrany nese `Agent`, ktereho gateway netvori."""
    db = _FakeDb(clients=[_FakeClient("Admin UI", "gw-ad")], policies={"p1": ["gpt-4o"]})
    docs = await build_inventory(db, namespace="gateway", version="test")
    consumers = [d for d in docs if d["kind"] == "Consumer"]
    assert consumers and all("edges" not in c for c in consumers)


def test_kontrola_proti_sobe_zachyti_podstrcenou_vadu():
    """Kdyby validator nic nekontroloval, predchozi testy by prosly nad cimkoli."""
    defs = _schema_defs()
    rozbity = {
        "kind": "Model", "id": "agentspm:model:gateway:x", "schema_version": "0.1",
        "source": {"collector": "gateway", "collected_at": "2026-01-01T00:00:00Z", "raw_ref": "x"},
        "region": None, "hosting": "self-hosted", "edges": {"routed_via": "x"},
    }
    problems = _check_against_schema(rozbity, defs)
    assert any("edges" in p for p in problems)
    assert any("hosting" in p for p in problems)


@pytest.mark.asyncio
async def test_deaktivovany_klient_v_inventari_neni():
    """Schema nema pole „vypnuto", takze poslat ho = tvrdit, ze je aktivni.

    Doloženo zivym behem: deaktivovany smoke-test klient vyrobil dve zjisteni
    (ID-003 entitlementy, ID-004 rotace credentialu) k uctu, ktery uz nelze pouzit.
    """
    aktivni = _FakeClient("Aktivni", "gw-a")
    vypnuty = _FakeClient("Vypnuty", "gw-v")
    vypnuty.active = False
    db = _FakeDb(clients=[aktivni, vypnuty], policies={"p1": []})
    docs = await build_inventory(db, namespace="gateway", version="test")
    ids = " ".join(doc["id"] for doc in docs)
    assert "Aktivni" in ids
    assert "Vypnuty" not in ids
