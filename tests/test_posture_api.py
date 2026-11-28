"""HTTP vrstva posture feedu: autentizace, ETag/304, strankovani, JWS.

Co se tu overuje a proc zvlast od `test_posture_contract.py`: tam jde o TVAR dat
proti kontraktu, tady o chovani endpointu — tedy ze se bez tokenu nic nevyda,
ze 304 opravdu nastane, ze vadny kurzor je 400 a ne 500, a ze podepsany seznam
jde overit VEREJNYM klicem (podpis, ktery si nikdo neoveril, neni podpis).
"""
import base64
import json
from datetime import datetime, timedelta, timezone

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.api.v1 import posture
from app.database import get_db
from app.posture.agents import _LAST_IAT_KEY as _LAST_IAT_KEY_FOR_TEST
from app.posture.canonical import EVENT_CHAIN_GENESIS, compute_record_hash

STATIC_TOKEN = "posture-test-token-0123456789"


# --- fake DB ----------------------------------------------------------------


class _Result:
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


class _Record:
    def __init__(self, minute, status="success", model="gpt-4o", request_id=None):
        self.request_id = request_id or f"r-{minute}"
        self.timestamp = datetime(2026, 10, 27, 10, minute, tzinfo=timezone.utc)
        self.status = status
        self.http_status = 200 if status == "success" else 400
        self.model_requested = model
        self.mcp_tool_name = None
        self.mcp_server_id = None


class _Client:
    def __init__(self, name="Admin UI", prefix="gw-ad"):
        self.name = name
        self.key_prefix = prefix
        self.policy_id = "p1"
        self.active = True


class _Db:
    """Minimalni nahrada session: inventar, udalosti a `system_config`."""

    def __init__(self, records=(), declarations=None, registrations=()):
        self.records = list(records)
        self.config: dict[str, str] = {}
        #: request_id -> deklarovane URN agenta (hlavicka X-Agent-Id)
        self.declarations: dict[str, str] = dict(declarations or {})
        #: registrovana URN (jen ta patri do podepsaneho seznamu)
        self.registrations = set(registrations)

    async def execute(self, statement, params=None):
        text = str(statement)
        if "provider_registry" in text:
            return _Result([("openai", "US")])
        if "allowed_models" in text:
            return _Result([(["gpt-4o"],)])
        if "dlp_rules" in text:
            return _Result([(12,)])
        if "mcp_servers" in text:
            return _Result([])
        if "system_config" in text and text.strip().lower().startswith("select"):
            key = (params or {}).get("k")
            value = self.config.get(key)
            return _Result([(value,)] if value is not None else [])
        if "system_config" in text:
            self.config[(params or {})["k"]] = (params or {})["v"]
            return _Result([])
        if "agent_declarations" in text:
            rows = []
            for rid, value in self.declarations.items():
                urn, attested = value if isinstance(value, tuple) else (value, False)
                rows.append((rid, urn, attested))
            return _Result(rows)
        if "agent_registrations" in text:
            return _Result([(urn,) for urn in sorted(self.registrations)])
        if "audit_records" in text:
            return _Result(self.records)
        if "clients" in text:
            return _Result([_Client()])
        raise AssertionError(f"neocekavany dotaz: {text[:80]}")

    async def commit(self):
        return None


def _app(db: _Db) -> FastAPI:
    app = FastAPI()
    app.include_router(posture.router)

    async def _override():
        yield db

    app.dependency_overrides[get_db] = _override
    return app


@pytest.fixture
def signing_key():
    key = ec.generate_private_key(ec.SECP256R1())
    pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_pem = key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return base64.b64encode(pem).decode(), public_pem.decode()


def _install_settings(**overrides):
    """Nastavi Settings BEZ `.env`.

    Proc explicitne: `Settings` cte `.env` z pracovniho adresare, takze test
    "bez podepisovaciho klice" prochazel jen na stroji, kde ten klic v `.env`
    jeste nebyl — a po jeho nastaveni zacal padat v plnem behu, ale sam o sobe
    prochazel. `_env_file=None` tu zavislost odrizne.
    """
    import app.config.settings as settings_mod

    base = {
        "DATABASE_URL": "postgresql+asyncpg://test:test@localhost/test",
        "REDIS_URL": "redis://localhost:6379/0",
        "SECRET_KEY": "test-secret-key-for-testing-only",
        "ENVIRONMENT": "development",
        "POSTURE_READER_TOKEN": STATIC_TOKEN,
        "POSTURE_NAMESPACE": "gateway",
    }
    base.update(overrides)
    settings_mod._settings = settings_mod.Settings(_env_file=None, **base)
    return settings_mod._settings


@pytest.fixture(autouse=True)
def _settings():
    import app.config.settings as settings_mod

    _install_settings()
    yield
    settings_mod._settings = None


def _auth():
    return {"Authorization": f"Bearer {STATIC_TOKEN}"}


# --- autentizace ------------------------------------------------------------


def test_bez_tokenu_je_401_s_hlavickou_www_authenticate():
    with TestClient(_app(_Db())) as client:
        r = client.get("/posture/inventory")
    assert r.status_code == 401
    assert r.headers.get("WWW-Authenticate") == "Bearer"
    assert r.json()["detail"]["error"] == "unauthorized"


def test_spatny_token_je_401_a_nevyda_nic():
    with TestClient(_app(_Db())) as client:
        r = client.get("/posture/inventory", headers={"Authorization": "Bearer nope"})
    assert r.status_code == 401
    assert "items" not in r.text


def test_token_bez_schematu_bearer_neprojde():
    with TestClient(_app(_Db())) as client:
        r = client.get(
            "/posture/inventory", headers={"Authorization": f"Basic {STATIC_TOKEN}"}
        )
    assert r.status_code == 401


# --- inventory --------------------------------------------------------------


def test_inventory_vraci_stranku_a_silny_etag():
    with TestClient(_app(_Db())) as client:
        r = client.get("/posture/inventory", headers=_auth())
    assert r.status_code == 200
    assert r.headers["ETag"].startswith('"') and len(r.headers["ETag"]) == 66
    body = r.json()
    assert set(body) == {"items", "next_cursor"}
    assert body["items"]


def test_shodny_etag_da_304_a_prazdne_telo():
    db = _Db()
    with TestClient(_app(db)) as client:
        first = client.get("/posture/inventory", headers=_auth())
        again = client.get(
            "/posture/inventory",
            headers={**_auth(), "If-None-Match": first.headers["ETag"]},
        )
    assert again.status_code == 304
    assert again.content == b""
    assert again.headers["ETag"] == first.headers["ETag"]


def test_strankovani_projde_cely_inventar_bez_duplikatu():
    with TestClient(_app(_Db())) as client:
        seen: list[str] = []
        cursor = None
        for _ in range(20):
            params = {"limit": 2}
            if cursor:
                params["cursor"] = cursor
            page = client.get("/posture/inventory", headers=_auth(), params=params).json()
            seen.extend(doc["id"] for doc in page["items"])
            cursor = page["next_cursor"]
            if not cursor:
                break
    assert cursor is None, "strankovani neskoncilo"
    assert len(seen) == len(set(seen)), "stranky se prekryvaji"


def test_nedekodovatelny_kurzor_je_400_ne_500():
    with TestClient(_app(_Db())) as client:
        r = client.get("/posture/inventory", headers=_auth(), params={"cursor": "@@@"})
    assert r.status_code == 400
    assert r.json()["detail"]["error"] == "bad_request"


# --- events -----------------------------------------------------------------


def test_events_jsou_ndjson_a_retezec_se_prepocita():
    """Hash se overuje TIMTEZ postupem jako u spotrebitele."""
    db = _Db(records=[_Record(1), _Record(2), _Record(3, status="dlp_block")])
    with TestClient(_app(db)) as client:
        r = client.get(
            "/posture/events", headers=_auth(), params={"since": "1970-01-01T00:00:00Z"}
        )
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("application/x-ndjson")
    import json

    events = [json.loads(line) for line in r.text.splitlines() if line]
    assert len(events) == 3
    prev = EVENT_CHAIN_GENESIS
    for event in events:
        assert event["prev_hash"] == prev
        assert event["record_hash"] == compute_record_hash(prev, event)
        prev = event["record_hash"]


def test_since_nerozbije_navaznost_retezce():
    """Prvni vracena udalost musi navazovat na hash te PRED riznutim."""
    db = _Db(records=[_Record(1), _Record(2), _Record(3)])
    import json

    with TestClient(_app(db)) as client:
        vse = [
            json.loads(line)
            for line in client.get(
                "/posture/events",
                headers=_auth(),
                params={"since": "1970-01-01T00:00:00Z"},
            ).text.splitlines()
            if line
        ]
        rest = [
            json.loads(line)
            for line in client.get(
                "/posture/events",
                headers=_auth(),
                params={"since": "2026-10-27T10:01:00Z"},
            ).text.splitlines()
            if line
        ]
    assert len(rest) == 2
    assert rest[0]["prev_hash"] == vse[0]["record_hash"]
    assert rest[0]["record_hash"] == vse[1]["record_hash"]


def test_events_bez_zaznamu_vraci_prazdne_telo_ne_chybu():
    with TestClient(_app(_Db())) as client:
        r = client.get(
            "/posture/events", headers=_auth(), params={"since": "1970-01-01T00:00:00Z"}
        )
    assert r.status_code == 200
    assert r.text == ""


def test_events_bez_parametru_since_je_422():
    """Kontrakt ma `since` jako povinny — chybejici parametr neni prazdna davka."""
    with TestClient(_app(_Db())) as client:
        r = client.get("/posture/events", headers=_auth())
    assert r.status_code == 422


# --- agents (JWS) -----------------------------------------------------------


def test_agents_bez_podepisovaciho_klice_je_503_ne_nepodepsany_seznam():
    with TestClient(_app(_Db())) as client:
        r = client.get("/posture/agents", headers=_auth(), params={"status": "approved"})
    assert r.status_code == 503
    assert r.json()["detail"]["error"] == "unavailable"


def test_agents_jiny_status_je_400():
    with TestClient(_app(_Db())) as client:
        r = client.get("/posture/agents", headers=_auth(), params={"status": "pending"})
    assert r.status_code == 400


def test_agents_vraci_jws_overitelny_verejnym_klicem(signing_key):
    private_b64, public_pem = signing_key
    _install_settings(
        POSTURE_SIGNING_KEY_B64=private_b64, POSTURE_SIGNING_KID="gw-posture-1"
    )

    db = _Db()
    with TestClient(_app(db)) as client:
        r = client.get("/posture/agents", headers=_auth(), params={"status": "approved"})
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("application/jose")
    token = r.text.strip()
    header = jwt.get_unverified_header(token)
    assert header["alg"] == "ES256"
    assert header["kid"] == "gw-posture-1"
    payload = jwt.decode(token, public_pem, algorithms=["ES256"])
    assert set(payload) == {
        "iat", "exp", "scan_id", "policy_pack_version", "graph_snapshot_hash", "agents"
    }
    # Kontrakt: exp - iat nejvys 26 h.
    assert 0 < payload["exp"] - payload["iat"] <= 26 * 3600
    assert len(payload["graph_snapshot_hash"]) == 64
    # ADR-0004: bez registrace client_id x agent_urn neni co attestovat.
    assert payload["agents"] == []


def test_iat_neklesa_a_nikdy_neukazuje_do_budoucnosti(signing_key):
    """Monotonie = „neklesne pod posledni prijaty"; shoda je v poradu, budoucnost ne.

    Prvni verze implementace posouvala `iat` na `last + 1`, takze druhy seznam
    v te same sekunde mel cas o sekundu dopredu — a PyJWT ho odmitl jako
    „not yet valid". Tenhle test to drzi.
    """
    private_b64, public_pem = signing_key
    _install_settings(
        POSTURE_SIGNING_KEY_B64=private_b64, POSTURE_SIGNING_KID="gw-posture-1"
    )

    db = _Db()
    with TestClient(_app(db)) as client:
        first = client.get(
            "/posture/agents", headers=_auth(), params={"status": "approved"}
        ).text.strip()
        second = client.get(
            "/posture/agents", headers=_auth(), params={"status": "approved"}
        ).text.strip()
    # Dekoduje se s verify_iat (vychozi), takze `iat` v budoucnosti test SHODI.
    a = jwt.decode(first, public_pem, algorithms=["ES256"])
    b = jwt.decode(second, public_pem, algorithms=["ES256"])
    assert b["iat"] >= a["iat"], "iat klesl — to je replay, ktery verifikator odmitne"
    assert b["iat"] <= int(datetime.now(timezone.utc).timestamp()), (
        "iat ukazuje do budoucnosti"
    )


def test_vraceny_cas_zastavi_vydani_seznamu(signing_key):
    """Gateway, ktera nevi, kolik je hodin, nema vydavat tvrzeni „stav k okamziku X"."""
    private_b64, _public_pem = signing_key
    _install_settings(
        POSTURE_SIGNING_KEY_B64=private_b64, POSTURE_SIGNING_KID="gw-posture-1"
    )

    db = _Db()
    # Posledni vydany iat o rok dopredu = hodiny se vratily zpet.
    db.config[_LAST_IAT_KEY_FOR_TEST] = str(int(datetime.now(timezone.utc).timestamp()) + 31_536_000)
    with TestClient(_app(db)) as client:
        r = client.get("/posture/agents", headers=_auth(), params={"status": "approved"})
    assert r.status_code == 503
    assert "hodiny" in r.json()["detail"]["detail"]


def test_scan_id_je_deterministicky_pro_stejny_snimek(signing_key):
    private_b64, public_pem = signing_key
    _install_settings(
        POSTURE_SIGNING_KEY_B64=private_b64, POSTURE_SIGNING_KID="gw-posture-1"
    )

    with TestClient(_app(_Db())) as client:
        a = jwt.decode(
            client.get(
                "/posture/agents", headers=_auth(), params={"status": "approved"}
            ).text.strip(),
            public_pem, algorithms=["ES256"],
        )
        b = jwt.decode(
            client.get(
                "/posture/agents", headers=_auth(), params={"status": "approved"}
            ).text.strip(),
            public_pem, algorithms=["ES256"],
        )
    assert a["scan_id"] == b["scan_id"]
    assert a["graph_snapshot_hash"] == b["graph_snapshot_hash"]


def test_expirace_je_v_budoucnosti(signing_key):
    private_b64, public_pem = signing_key
    _install_settings(
        POSTURE_SIGNING_KEY_B64=private_b64, POSTURE_SIGNING_KID="gw-posture-1"
    )

    with TestClient(_app(_Db())) as client:
        payload = jwt.decode(
            client.get(
                "/posture/agents", headers=_auth(), params={"status": "approved"}
            ).text.strip(),
            public_pem, algorithms=["ES256"],
        )
    assert datetime.fromtimestamp(payload["exp"], timezone.utc) > datetime.now(
        timezone.utc
    ) + timedelta(hours=20)


# --- deklarovane URN agenta v udalostech a v podepsanem seznamu --------------


def test_udalosti_nesou_deklarovane_urn():
    """ADR-0004: `agent_id` je to, co volajici deklaroval — nic odvozeneho."""
    import json

    db = _Db(
        records=[_Record(1, request_id="r-a"), _Record(2, request_id="r-b")],
        declarations={"r-a": "agentspm:agent:gateway:claims-triage"},
    )
    with TestClient(_app(db)) as client:
        text = client.get(
            "/posture/events", headers=_auth(), params={"since": "1970-01-01T00:00:00Z"}
        ).text
    events = [json.loads(line) for line in text.splitlines() if line]
    assert events[0]["agent_id"] == "agentspm:agent:gateway:claims-triage"
    assert events[0]["attested"] is False  # deklarace bez registrace (Z2)
    assert events[1]["agent_id"] is None
    assert events[1]["attested"] is False


def test_attested_deklarace_nese_attested_true():
    """Registrovany par client x URN se do udalosti propise jako attested."""
    import json

    db = _Db(
        records=[_Record(1, request_id="r-a")],
        declarations={"r-a": ("agentspm:agent:gateway:claims-triage", True)},
    )
    with TestClient(_app(db)) as client:
        text = client.get(
            "/posture/events", headers=_auth(), params={"since": "1970-01-01T00:00:00Z"}
        ).text
    events = [json.loads(line) for line in text.splitlines() if line]
    assert events[0]["attested"] is True


def test_events_nesou_chain_epoch_hlavicku():
    """Kontrakt 0.2.0: epocha = verze projekce + pocitadlo purge (nalez Z1).

    Zmena epochy rika konzumentovi „legitimne prestaveny retezec, re-ankoruj"
    misto trvaleho falesneho poplachu o manipulaci.
    """
    from app.posture.events import PROJECTION_VERSION

    db = _Db(records=[_Record(1)])
    with TestClient(_app(db)) as client:
        r = client.get(
            "/posture/events", headers=_auth(), params={"since": "1970-01-01T00:00:00Z"}
        )
    # Epoch = "<instance-nonce>.<namespace>.<projection>.<counter>"; the
    # namespace is part of it because it feeds the URNs (audit X1), the
    # instance nonce re-anchors a fresh/restored DB, and the counter moves on a
    # purge or an MCP rename/delete.
    epoch = r.headers["X-Posture-Chain-Epoch"]
    instance, namespace, projection, counter = epoch.rsplit(".", 3)
    assert instance and projection == str(PROJECTION_VERSION) and counter == "0"
    assert namespace == "gateway"  # settings.posture_namespace default
    assert "X-Posture-Events-Truncated" not in r.headers

    db.config["posture.chain_epoch"] = "3"
    with TestClient(_app(db)) as client:
        r = client.get(
            "/posture/events", headers=_auth(), params={"since": "1970-01-01T00:00:00Z"}
        )
    # Same instance nonce + namespace, counter advanced to 3.
    assert r.headers["X-Posture-Chain-Epoch"] == f"{instance}.{namespace}.{PROJECTION_VERSION}.3"


def test_plne_okno_hlasi_truncated(monkeypatch):
    """Plny LIMIT znamena mozna chybejici NOVE udalosti — hlavicka i alert (N3/G8)."""
    import app.api.v1.posture as posture_mod
    import app.posture.events as events_mod

    monkeypatch.setattr(events_mod, "MAX_EVENTS", 2)
    fired: list[str] = []

    async def _capture(event_type, payload):
        fired.append(event_type)

    monkeypatch.setattr(posture_mod, "fire_alert", _capture)
    db = _Db(records=[_Record(1), _Record(2), _Record(3)])
    with TestClient(_app(db)) as client:
        r = client.get(
            "/posture/events", headers=_auth(), params={"since": "1970-01-01T00:00:00Z"}
        )
    assert r.headers.get("X-Posture-Events-Truncated") == "true"
    assert "posture_feed_truncated" in fired  # audit G8: operator is alerted


def test_podepsany_seznam_nese_jen_registrovana_urn(signing_key):
    """Deklarace se do seznamu NESMI dostat: hlavicku ovlivnuje volajici."""
    private_b64, public_pem = signing_key
    _install_settings(
        POSTURE_SIGNING_KEY_B64=private_b64, POSTURE_SIGNING_KID="gw-posture-1"
    )
    db = _Db(
        declarations={"r-a": "agentspm:agent:gateway:podvrzeny"},
        registrations={"agentspm:agent:gateway:registrovany"},
    )
    with TestClient(_app(db)) as client:
        token = client.get(
            "/posture/agents", headers=_auth(), params={"status": "approved"}
        ).text.strip()
    payload = jwt.decode(token, public_pem, algorithms=["ES256"])
    assert payload["agents"] == ["agentspm:agent:gateway:registrovany"]
    assert "podvrzeny" not in json.dumps(payload)
