"""Jedine misto, kde se pocita kanonikal auditniho retezce.

Proc to ma byt na jednom miste: vzorec byl opsany ve dvou souborech
(`app/audit/service.py` pri zapisu, `app/api/v1/compliance/operations.py` pri
verifikaci) a kazda kopie pracovala s jinymi hodnotami. Pri zapisu byly
`record.id` a `record.timestamp` jeste None -- `id` ma Python-side
`default=uuid.uuid4` a `timestamp` ma `server_default`, takze oboje priradi az
flush, ktery nastava POZDEJI nez vypocet hashe. Verifikace dosazovala realne
ulozene hodnoty, a proto nemohla nikdy projit. Duplikat byl duvod, proc si toho
nikdo nevsiml, takze oprava je jedna funkce pro oba smery.

Kanonikal v1 (puvodni) vazal jen `client_id`, `status` a `prev_hash`; zmena
poctu tokenu, provideru, `http_status` nebo `user_email` retezec nerozbila.
Kanonikal v2 vaze vsechna neodvozena pole zaznamu a nese ve sve nulte polozce
cislo verze, takze verzi nejde snizit, aniz by se hash rozpadl.
"""
import hashlib
import hmac
import json
import uuid
from datetime import datetime, timezone

CHAIN_VERSION = 2
GENESIS = "0" * 64

#: Pole zaznamu, ktera vstupuji do kanonikalu v2. `id`, `timestamp` a `prev_hash`
#: jsou pridany zvlast (jsou povinne a maji pevnou pozici). Derivovana pole
#: (`record_hash`, `hash_version`) do kanonikalu nepatri.
V2_FIELDS: tuple[str, ...] = (
    "request_id",
    "client_id",
    "key_prefix",
    "client_request_id",
    "use_case",
    "model_requested",
    "provider_used",
    "status",
    "http_status",
    "prompt_tokens",
    "completion_tokens",
    "total_tokens",
    "latency_ms",
    "provider_request_id",
    "security_risk_level",
    "security_action",
    "security_pattern_ids",
    "data_region",
    "user_email",
    "mcp_server_id",
    "mcp_tool_name",
    "mcp_params_hash",
    "mcp_result_status",
)


def _norm(value: object) -> object:
    """Prevede hodnotu na podobu, ktera prezije kolecko pres databazi.

    Datum se normalizuje do UTC a ISO 8601 (jinak by tentyz okamzik s jinym
    offsetem dal jiny hash). UUID na text. Zbytek (int, str, None, list z JSONB)
    se nechava, protoze `json.dumps` je serializuje jednoznacne -- a prave
    jednoznacnost je tu podstatna: `None` a prazdny retezec musi dat jiny
    kanonikal, coz zretezeni pres `|` nezaruci.
    """
    if isinstance(value, datetime):
        if value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc).isoformat()
    if isinstance(value, uuid.UUID):
        return str(value)
    return value


def canonical_record(record: object, prev_hash: str) -> str:
    """Kanonikal v2 jednoho auditniho zaznamu."""
    payload: list[object] = [
        CHAIN_VERSION,
        "record",
        _norm(getattr(record, "id", None)),
        _norm(getattr(record, "timestamp", None)),
    ]
    payload.extend(_norm(getattr(record, name, None)) for name in V2_FIELDS)
    payload.append(prev_hash)
    return json.dumps(payload, separators=(",", ":"), ensure_ascii=True)


def canonical_anchor(anchor: object, prev_anchor_hash: str) -> str:
    """Kanonikal kotvy segmentu.

    Kotva je doklad, ze retezec zacina tam, kde zacina, legitimne -- protoze mu
    retence odrezala zacatek. Musi byt tedy sama tamper-evident a navazana na
    predchozi kotvu, jinak by stacilo kotvu smazat.
    """
    payload: list[object] = [
        CHAIN_VERSION,
        "anchor",
        _norm(getattr(anchor, "id", None)),
        _norm(getattr(anchor, "created_at", None)),
        getattr(anchor, "kind", None),
        getattr(anchor, "boundary_hash", None),
        _norm(getattr(anchor, "boundary_timestamp", None)),
        getattr(anchor, "records_removed", None),
        getattr(anchor, "note", None),
        prev_anchor_hash,
    ]
    return json.dumps(payload, separators=(",", ":"), ensure_ascii=True)


def digest(key: str, canonical: str) -> str:
    return hmac.new(key.encode(), canonical.encode(), hashlib.sha256).hexdigest()


def matches(key: str, canonical: str, stored: str | None) -> bool:
    """Porovnani v konstantnim case; chybejici hash nikdy neodpovida."""
    if not stored:
        return False
    return hmac.compare_digest(stored, digest(key, canonical))
