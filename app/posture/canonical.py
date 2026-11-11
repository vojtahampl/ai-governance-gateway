"""Kanonicka serializace a hashovani pro posture feedy (kontrakt agentspm v0.1).

Tohle MUSI byt bajtove shodne s `agentspm/canonical.py` a `agentspm/gwverify.py`,
jinak si spotrebitel prepocita jiny `record_hash` a celou davku odmitne — spravne,
protoze nerozpozna "jiny zpusob serializace" od "prepsana historie".

Zamerne se tu nic nedovozuje z prostredi ani z hodin: dve volani nad stejnym
vstupem musi dat stejny vystup.
"""
import hashlib
import json
from typing import Any

#: Pole, ktera se do hashe NEzapocitavaji (jsou to prave ty hashove).
_HASH_FIELDS = ("record_hash", "prev_hash")


def canonical_json(value: Any) -> str:
    """Kanonicky JSON: setrideny klice, bez mezer, UTF-8, bez NaN."""
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def sha256_hex(data: str | bytes) -> str:
    payload = data.encode("utf-8") if isinstance(data, str) else data
    return hashlib.sha256(payload).hexdigest()


#: Zacatek retezce udalosti. Kontrakt rika „documented genesis constant, never
#: from null" — tahle hodnota je ta dokumentovana konstanta a je shodna
#: s `agentspm.gwverify.EVENT_CHAIN_GENESIS`.
EVENT_CHAIN_GENESIS = sha256_hex(b"agentspm:gateway:events:genesis")


def event_body(event: dict[str, Any]) -> dict[str, Any]:
    """Hashovana cast udalosti: vse krome hashovych poli."""
    return {k: v for k, v in event.items() if k not in _HASH_FIELDS}


def compute_record_hash(prev_hash: str, event: dict[str, Any]) -> str:
    """record_hash = SHA-256(prev_hash || kanonicky JSON tela udalosti)."""
    return sha256_hex(prev_hash + canonical_json(event_body(event)))


def content_hash(value: Any) -> str:
    """Hash obsahu pro `graph_snapshot_hash`.

    Casove znacky jsou volatilni metadata behu, ne obsah grafu — proto se pred
    hashovanim odstranuji. Bez toho by se snapshot hash menil pri kazdem sberu
    nezmeneneho grafu a nic by nedokazoval.
    """
    return sha256_hex(canonical_json(strip_timestamps(value)))


#: Shodne s `agentspm.canonical.TIMESTAMP_KEYS`.
TIMESTAMP_KEYS = frozenset(
    {"collected_at", "last_seen", "entitlement_review_at", "evaluated_at"}
)


def strip_timestamps(value: Any) -> Any:
    if isinstance(value, dict):
        return {
            k: strip_timestamps(v) for k, v in value.items() if k not in TIMESTAMP_KEYS
        }
    if isinstance(value, list):
        return [strip_timestamps(item) for item in value]
    return value
