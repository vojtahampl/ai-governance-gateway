"""Uroven containmentu mezi jednim klientem a celou sluzbou.

Mezi "odvolat jednoho klienta" (`Client.active = false`) a "zastavit sluzbu"
(`docker compose stop`) nebyl zadny krok. Pri incidentu je to spatna volba:
odvolavat klienty po jednom je pomale a zastavit vsechno je drahe.

Rezimy:

``normal``
    Bezny provoz.
``restricted``
    Projdou jen klienti na vyslovnem seznamu. Pouzitelne, kdyz je potreba udrzet
    bezici neco kriticke a zbytek zastavit.
``halted``
    Zadny provozni pozadavek neprojde. Administrace a vykaznictvi bezi dal, aby
    slo incident resit a dolozit.

Polarita: vychozi stav je `normal`, protoze tohle je **prepinac pro incident**,
ne vstupni brana. Kdyz se stav nepodari precist, pouzije se POSLEDNI ZNAMY —
jinak by stacil vypadek databaze k tomu, aby se `halted` tise zrusil.
"""
import logging
from dataclasses import dataclass

logger = logging.getLogger(__name__)

MODE_NORMAL = "normal"
MODE_RESTRICTED = "restricted"
MODE_HALTED = "halted"
VALID_MODES = (MODE_NORMAL, MODE_RESTRICTED, MODE_HALTED)

CONFIG_KEY_MODE = "containment.mode"
CONFIG_KEY_ALLOWED = "containment.allowed_client_ids"
CONFIG_KEY_REASON = "containment.reason"


@dataclass(frozen=True)
class ContainmentState:
    mode: str = MODE_NORMAL
    allowed_client_ids: frozenset = frozenset()
    reason: str | None = None

    @property
    def is_active(self) -> bool:
        return self.mode != MODE_NORMAL


#: Posledni uspesne precteny stav. Drzi se proto, aby chyba cteni nerusila
#: aktivni containment.
_last_known = ContainmentState()


async def _load(db) -> ContainmentState:
    from sqlalchemy import select

    from app.admin_config.models import SystemConfig

    rows = (
        await db.execute(
            select(SystemConfig).where(
                SystemConfig.key.in_([CONFIG_KEY_MODE, CONFIG_KEY_ALLOWED, CONFIG_KEY_REASON])
            )
        )
    ).scalars().all()
    values = {row.key: row.value for row in rows}

    mode = str(values.get(CONFIG_KEY_MODE) or MODE_NORMAL).strip().lower()
    if mode not in VALID_MODES:
        # Neznamy rezim se NEinterpretuje jako `normal`: nekdo ho nastavoval
        # umyslne a preklep nema vest k tomu, ze se omezeni zrusi.
        logger.critical(
            "CONTAINMENT MODE '%s' is not recognised — treating as '%s'", mode, MODE_HALTED
        )
        mode = MODE_HALTED

    raw_allowed = values.get(CONFIG_KEY_ALLOWED) or []
    if isinstance(raw_allowed, str):
        allowed = {part.strip() for part in raw_allowed.split(",") if part.strip()}
    else:
        allowed = {str(item).strip() for item in raw_allowed if str(item).strip()}

    reason = values.get(CONFIG_KEY_REASON)
    return ContainmentState(mode, frozenset(allowed), str(reason) if reason else None)


async def current_state(db) -> ContainmentState:
    """Vrati aktualni stav containmentu (cachovane pres ConfigStore)."""
    global _last_known
    from app.admin_config.config_store import get_config_store

    try:
        state = await get_config_store().get("containment", lambda: _load(db))
    except Exception as exc:
        logger.critical(
            "CONTAINMENT STATE UNREADABLE — keeping last known mode '%s': %s",
            _last_known.mode, exc,
        )
        return _last_known

    if isinstance(state, ContainmentState):
        _last_known = state
        return state
    return _last_known


async def enforce(db, client_id: str | None) -> None:
    """Jedno misto, kterym MUSI projit kazda cesta k poskytovateli / MCP serveru
    (API chat, SSO chat, MCP proxy). Nacte stav a vyhodi `ContainmentError`,
    kdyz pozadavek v aktualnim rezimu neprojde.

    Audit 2G1: kontrola zila jen v `app/api/v1/chat.py`, takze `halted` zastavil
    jen `/v1/chat/completions` — SSO chat i MCP proxy bezely dal. `halted` musi
    znamenat, ze NEPROJDE zadny provozni pozadavek.
    """
    state = await current_state(db)
    if state.is_active:
        check(state, client_id)


def check(state: ContainmentState, client_id: str | None) -> None:
    """Vyhodi `ContainmentError`, kdyz pozadavek v aktualnim rezimu neprojde."""
    from app.exceptions import ContainmentError

    if state.mode == MODE_NORMAL:
        return
    if state.mode == MODE_HALTED:
        raise ContainmentError(
            "Gateway is halted by operator containment", reason=state.reason
        )
    if state.mode == MODE_RESTRICTED:
        if client_id and str(client_id) in state.allowed_client_ids:
            return
        raise ContainmentError(
            "Gateway is in restricted containment; this client is not on the allow list",
            reason=state.reason,
        )
